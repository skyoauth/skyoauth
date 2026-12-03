// Self-test of the chapter record and the milestone checks of
// transcript.mjs (docs/proposals/demo-walkthroughs.md §6.1 to §6.3, §6.9),
// pure: no browser, no ffmpeg, no network:
//   node --test scripts/demo/milestone.test.mjs
//
// Each milestone case builds its directory under a fresh temporary
// directory from the committed sample milestone (scripts/demo/sample/m1a)
// and one change, and expects the exact file:line message.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs, { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, symlinkSync, truncateSync, unlinkSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { MAX_CHAPTER_CHARS, MAX_MANIFEST_BYTES, MAX_RECORD_BYTES, MAX_REPORTED_ENTRIES, argumentLabel, checkMilestone, joinJourneys, jsonErrorOffset, main, parseManifest, printableName, readNoFollow, scanJson, secretsFromEnv, secretsFromFile, validateTranscript } from './transcript.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const SCRIPT = join(HERE, 'transcript.mjs');
const SAMPLE = join(HERE, 'sample', 'sample.transcript.jsonl');
const SAMPLE_M1A = join(HERE, 'sample', 'm1a');
const KEY_FILE = join(HERE, '..', '..', 'tests', 'conformance', 'fixtures', '_recovery', 'recovery.test-key.json');
const KEYS = JSON.parse(readFileSync(KEY_FILE, 'utf8')).keys;
const TMP = mkdtempSync(join(tmpdir(), 'demo-milestone-test-'));
after(() => rmSync(TMP, { recursive: true, force: true }));

const JWT = 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl';
const SIG_HEX = createHash('sha512').update('demo signature').digest('hex');
const B64 = createHash('sha512').update('demo b64').digest('base64url');

const line = (step, type, text, allow) => JSON.stringify(allow ? { step, type, text, allow } : { step, type, text });
// A transcript of [type, text, allow?] records, steps from 0.
const transcript = (...records) => records.map(([type, text, allow], step) => `${line(step, type, text, allow)}\n`).join('');
const check = (text, options) => validateTranscript(Buffer.from(text, 'utf8'), options);
const errorsOf = (text, options) => check(text, options).errors;

let dirs = 0;
// A copy of the sample milestone in a fresh directory named `name`;
// `files` replaces (string) or removes (null) files in it.
function milestone(files = {}, name = 'm1a') {
  const root = join(TMP, `case-${++dirs}`);
  const dir = join(root, name);
  mkdirSync(root);
  cpSync(SAMPLE_M1A, dir, { recursive: true });
  for (const [f, content] of Object.entries(files)) {
    if (content === null) rmSync(join(dir, f), { recursive: true, force: true });
    else writeFileSync(join(dir, f), content);
  }
  return dir;
}
// Each problem as "<path relative to dir or as given>:<line>: message".
const problemsOf = (dir, options) => {
  const r = checkMilestone(dir, options);
  return r.problems.map((p) => `${p.path.startsWith(`${dir}/`) ? p.path.slice(dir.length + 1) : p.path}${p.line === null ? '' : `:${p.line}`}: ${p.message}`);
};
const sampleLines = (name) => readFileSync(join(SAMPLE_M1A, name), 'utf8').trimEnd().split('\n');
// A journey file from records [type, text] after its chapter.
const journey = (title, ...records) => transcript(['chapter', title], ...records);

describe('the chapter record (§6.1)', () => {
  it('is accepted as step 0 of a single file, as `check` reads it', () => {
    const { errors, records } = check(journey('M1a-2: Recover the operator', ['caption', 'c']));
    assert.deepEqual(errors, []);
    assert.deepEqual(records[0], { step: 0, type: 'chapter', text: 'M1a-2: Recover the operator' });
  });

  it('is refused at a later step of a single file', () => {
    assert.deepEqual(errorsOf(transcript(['caption', 'c'], ['chapter', 'M1a-1: Title'])), [
      { line: 2, message: 'a chapter is only allowed as the first record, at step 0 (a later one only in a joined milestone stream)' },
    ]);
  });

  it('is refused a second time in a single file', () => {
    assert.deepEqual(errorsOf(journey('M1a-1: One', ['caption', 'c'], ['chapter', 'M1a-1: Two'])), [
      { line: 3, message: 'a second chapter: a single journey file holds at most one, as step 0' },
    ]);
  });

  it('is not in the committed sample transcript', () => {
    const { errors, records } = validateTranscript(readFileSync(SAMPLE));
    assert.deepEqual(errors, []);
    assert.ok(records.length > 0 && records.every((r) => r.type !== 'chapter'));
  });

  it('is one line', () => {
    assert.deepEqual(errorsOf(journey('M1a-1: Two\nlines')), [{ line: 1, message: 'a chapter is one line: "text" holds a line feed' }]);
  });

  it(`is at most ${MAX_CHAPTER_CHARS} code points`, () => {
    const at = (n, ch = 'x') => `M1a-1: ${ch.repeat(n - 7)}`;
    assert.deepEqual(errorsOf(journey(at(MAX_CHAPTER_CHARS))), []);
    assert.deepEqual(errorsOf(journey(at(MAX_CHAPTER_CHARS, 'é'))), []);
    assert.deepEqual(errorsOf(journey(at(MAX_CHAPTER_CHARS + 1))), [{ line: 1, message: 'a chapter is at most 80 characters (code points), this one is 81' }]);
  });

  it('starts with a journey id, a colon, a space and a title', () => {
    for (const ok of ['M1a-1: t', 'M5-12: Title', 'M2b-3: a: b']) assert.deepEqual(errorsOf(journey(ok)), [], ok);
    for (const bad of ['Bootstrap the operator', 'M1a: no journey number', 'M1a-0: zero', 'M1a-01: leading zero', 'm1a-1: lower case', 'M1A-1: upper case', 'M6-1: no such milestone', 'M1c-1: no such part', 'M1a-1:no space', 'M1a-1: ', 'M1a-1:  blank first', ' M1a-1: leading blank']) {
      assert.deepEqual(errorsOf(journey(bad)), [{ line: 1, message: 'a chapter is "<journey id>: <title>": a journey id such as M1a-2, a colon, a space and a title' }], bad);
    }
  });

  it('does not end in a backslash (ffmpeg 6.1.1 joins the next line of its chapter metadata to it, escaped or not)', () => {
    for (const ok of ['M1a-1: a \\ b', 'M1a-1: a \\ ', 'M1a-1: a \\#']) assert.deepEqual(errorsOf(journey(ok)), [], ok);
    for (const bad of ['M1a-1: ends \\', 'M1a-1: two \\\\']) {
      assert.deepEqual(errorsOf(journey(bad)), [{ line: 1, message: 'a chapter does not end in a backslash (the mp4 chapter metadata would join the next line to it)' }], bad);
    }
  });

  it('takes no allow marker', () => {
    assert.deepEqual(errorsOf(transcript(['chapter', 'M1a-1: t', 'hex-across-lines'])), [{ line: 1, message: 'a chapter takes no "allow" marker' }]);
  });

  it('is transcript text: the secret, timestamp and --secret-file rules apply to its title', () => {
    assert.deepEqual(errorsOf(journey(`M1a-1: ${JWT}`)), [{ line: 1, message: 'JWT-shaped string in "text"' }]);
    assert.deepEqual(errorsOf(journey('M1a-1: Bearer abc123')), [{ line: 1, message: 'Bearer credential in "text"' }]);
    assert.deepEqual(errorsOf(journey('M1a-1: at 10:15:00')), [{ line: 1, message: 'timestamp-like value (time of day) in "text"' }]);
    const secrets = secretsFromFile(KEY_FILE);
    assert.deepEqual(errorsOf(journey(`M1a-1: ${KEYS[0].seed}`), { secrets }), [{ line: 1, message: 'the value of recovery.test-key.json keys[0].seed appears in the record' }]);
    assert.deepEqual(errorsOf(journey('M1a-1: x pw-not-real-1234'), { secrets: new Map([['DEMO_PW', 'pw-not-real-1234']]) }), [{ line: 1, message: 'the value of DEMO_PW appears in the record' }]);
  });

  it('in milestone mode: opens the stream at step 0, and is allowed at a later step', () => {
    const joined = transcript(['chapter', 'M1a-1: One'], ['caption', 'c'], ['chapter', 'M1a-2: Two'], ['output', 'o']);
    assert.deepEqual(errorsOf(joined, { milestone: true }), []);
    // `check` (the default mode) refuses the same bytes.
    assert.deepEqual(errorsOf(joined), [{ line: 3, message: 'a second chapter: a single journey file holds at most one, as step 0' }]);
    assert.deepEqual(errorsOf(transcript(['caption', 'c'], ['chapter', 'M1a-1: One']), { milestone: true }), [{ line: 1, message: 'a joined milestone stream opens with a chapter at step 0' }]);
  });

  it('in milestone mode: a chapter ends a run of output and note records', () => {
    const parts = [SIG_HEX.slice(0, 43), SIG_HEX.slice(43, 86), SIG_HEX.slice(86)];
    const run = (between) => transcript(['chapter', 'M1a-1: One'], ['output', parts[0]], ['output', parts[1]], ...between, ['output', parts[2]]);
    assert.deepEqual(errorsOf(run([['chapter', 'M1a-2: Two']]), { milestone: true }), []);
    // Control: without the chapter the three records are one run.
    assert.match(errorsOf(run([]), { milestone: true })[0].message, /^hex run of 96 .* across the records on lines 2-4/);
  });

  it('in a journey file of a milestone: opens it, and names the file\'s journey', () => {
    assert.deepEqual(errorsOf(journey('M1a-2: t'), { journeyFile: 'm1a-2.jsonl' }), []);
    assert.deepEqual(errorsOf(transcript(['caption', 'c']), { journeyFile: 'm1a-2.jsonl' }), [{ line: 1, message: 'a journey file of a milestone opens with its chapter, at step 0' }]);
    assert.deepEqual(errorsOf(journey('M1a-3: t'), { journeyFile: 'm1a-2.jsonl' }), [{ line: 1, message: 'the chapter names journey M1a-3, not this file\'s M1a-2' }]);
    assert.deepEqual(errorsOf(journey('M1a-3: t'), { journeyFile: 'notes.jsonl' }), [{ line: 1, message: 'the chapter names journey M1a-3, whose file is m1a-3.jsonl, not this one' }]);
    // An unreadable first line is reported once, not also as a missing chapter.
    assert.deepEqual(errorsOf('not json\n', { journeyFile: 'm1a-2.jsonl' }), [{ line: 1, message: 'not JSON at character 1' }]);
    assert.throws(() => validateTranscript(Buffer.from(journey('M1a-1: t')), { milestone: true, journeyFile: 'm1a-1.jsonl' }), /exclude each other/);
  });
});

describe('the sample milestone', () => {
  it('passes check-milestone, with the test keys too, and every caption is marked SAMPLE', () => {
    const r = checkMilestone(SAMPLE_M1A, { secrets: secretsFromFile(KEY_FILE) });
    assert.deepEqual(r.problems, []);
    assert.deepEqual(r.notes, []);
    assert.equal(r.milestone, 'M1a');
    assert.equal(r.files, 2);
    assert.ok(r.joined.filter((x) => x.type === 'caption').every((x) => /\bSAMPLE\b/.test(x.text)));
    assert.ok(r.joined.filter((x) => x.type === 'chapter').every((x) => /\bSAMPLE\b/.test(x.text)));
  });

  it('returns the manifest bytes it checked (render.mjs publishes them), and null when anything failed', () => {
    const r = checkMilestone(SAMPLE_M1A);
    assert.ok(Buffer.isBuffer(r.manifestBytes));
    assert.deepEqual(r.manifestBytes, readFileSync(join(SAMPLE_M1A, 'milestone.json')));
    const dir = milestone({ 'notes.txt': 'x' });
    assert.equal(checkMilestone(dir).manifestBytes, null);
    assert.equal(checkMilestone(milestone({ 'milestone.json': '{}' })).manifestBytes, null);
  });

  it('has two journeys whose titles hold each of \\ = ; # (for the mp4 chapter escaping, §6.6)', () => {
    const titles = checkMilestone(SAMPLE_M1A).joined.filter((x) => x.type === 'chapter').map((x) => x.text);
    assert.equal(titles.length, 2);
    for (const ch of ['\\', '=', ';', '#']) assert.ok(titles.some((t) => t.includes(ch)), ch);
  });
});

describe('the join (§6.3)', () => {
  it('renumbers: step = records in the earlier journeys + step in the file', () => {
    const r = checkMilestone(SAMPLE_M1A);
    const n1 = sampleLines('m1a-1.jsonl').length;
    assert.deepEqual(r.joined.map((x) => x.step), [...r.joined.keys()]);
    assert.deepEqual(r.joined[n1], { ...JSON.parse(sampleLines('m1a-2.jsonl')[0]), step: n1 });
    assert.deepEqual(joinJourneys([[{ step: 0, type: 'chapter', text: 'a' }, { step: 1, type: 'caption', text: 'b' }], [{ step: 0, type: 'chapter', text: 'c' }]]).map((x) => x.step), [0, 1, 2]);
    // The joined stream is a valid milestone-mode transcript.
    const bytes = r.joined.map((x) => `${JSON.stringify(x)}\n`).join('');
    assert.deepEqual(errorsOf(bytes, { milestone: true }), []);
  });

  it('finds a value split over a journey\'s last record and the next chapter, at file:line', () => {
    const last = sampleLines('m1a-1.jsonl').length + 1;
    const dir = milestone({ 'm1a-1.jsonl': `${sampleLines('m1a-1.jsonl').join('\n')}\n${line(last - 1, 'output', `sig: ${B64.slice(0, 84)}`)}\n` });
    assert.deepEqual(problemsOf(dir), [`m1a-2.jsonl:1: base64url run of 86 or more characters (signature-sized) across the records on m1a-1.jsonl:${last} - m1a-2.jsonl:1 (texts joined)`]);
  });

  it('finds a value split over a journey boundary with the chapter between (the chapter-stripped pass), at file:line', () => {
    const [a, b] = [JWT.slice(0, 33), JWT.slice(33)];
    const last = sampleLines('m1a-1.jsonl').length + 1;
    const dir = milestone({
      'm1a-1.jsonl': `${sampleLines('m1a-1.jsonl').join('\n')}\n${line(last - 1, 'output', `token ${a}`)}\n`,
      'm1a-2.jsonl': journey('M1a-2: SAMPLE second', ['output', `${b} end`]),
    });
    assert.deepEqual(problemsOf(dir), [`m1a-2.jsonl:2: JWT-shaped string across the records on m1a-1.jsonl:${last} - m1a-2.jsonl:2 (chapters removed)`]);
  });

  it('builds the joined passes from every parsed record: one invalid in its file still takes part', () => {
    const [a, b] = [JWT.slice(0, 33), JWT.slice(33)];
    const last = sampleLines('m1a-1.jsonl').length + 1;
    // Invalid alone twice over: a time of day, and not in canonical form.
    const bad = `{"step": ${last - 1}, "type": "output", "text": "at 10:15:00\\ntoken ${a}"}`;
    const dir = milestone({ 'm1a-1.jsonl': `${sampleLines('m1a-1.jsonl').join('\n')}\n${bad}\n`, 'm1a-2.jsonl': journey('M1a-2: SAMPLE second', ['output', b]) });
    assert.deepEqual(problemsOf(dir), [
      `m1a-1.jsonl:${last}: not in canonical form: keys step, type, text (then allow, if any) in that order, no spaces, no duplicate keys, JSON.stringify escaping`,
      `m1a-1.jsonl:${last}: timestamp-like value (time of day) in "text"`,
      `m1a-2.jsonl:2: JWT-shaped string across the records on m1a-1.jsonl:${last} - m1a-2.jsonl:2 (chapters removed)`,
    ]);
    assert.equal(checkMilestone(dir).joined, null);
  });

  it('runs no run window across a journey boundary: only the pairs cross it', () => {
    const parts = [SIG_HEX.slice(0, 43), SIG_HEX.slice(43, 86), SIG_HEX.slice(86)];
    const dir = milestone({
      'm1a-1.jsonl': journey('M1a-1: SAMPLE first', ['caption', 'SAMPLE'], ['output', parts[0]], ['output', parts[1]]),
      'm1a-2.jsonl': journey('M1a-2: SAMPLE second', ['output', parts[2]], ['caption', 'SAMPLE']),
    });
    assert.deepEqual(problemsOf(dir), []);
    // Control: the same three records in one file are one run, and refused.
    assert.match(problemsOf(milestone({ 'm1a-1.jsonl': journey('M1a-1: SAMPLE first', ['output', parts[0]], ['output', parts[1]], ['output', parts[2]]) }))[0], /^m1a-1\.jsonl:4: hex run of 96 .* across the records on lines 2-4/);
  });

  it('repeats no error: a value found in its file is not reported again across the boundary', () => {
    const last = sampleLines('m1a-1.jsonl').length + 1;
    const dir = milestone({
      'm1a-1.jsonl': `${sampleLines('m1a-1.jsonl').join('\n')}\n${line(last - 1, 'output', `token ${JWT}`)}\n`,
      'm1a-2.jsonl': journey('M1a-2: SAMPLE second', ['output', '.more']),
    });
    assert.deepEqual(problemsOf(dir), [`m1a-1.jsonl:${last}: JWT-shaped string in "text"`]);
  });

  it('repeats no error: a pair that both passes see (no chapter between) is reported once', () => {
    const [a, b] = [JWT.slice(0, 33), JWT.slice(33)];
    const last = sampleLines('m1a-1.jsonl').length + 1;
    const dir = milestone({
      'm1a-1.jsonl': `${sampleLines('m1a-1.jsonl').join('\n')}\n${line(last - 1, 'output', a)}\n`,
      'm1a-2.jsonl': transcript(['output', b], ['caption', 'SAMPLE']),
    });
    assert.deepEqual(problemsOf(dir), [
      'm1a-2.jsonl:1: a journey file of a milestone opens with its chapter, at step 0',
      `m1a-2.jsonl:1: JWT-shaped string across the records on m1a-1.jsonl:${last} - m1a-2.jsonl:1 (texts joined)`,
    ]);
  });

  it('carries allow markers over unchanged', () => {
    const key = createHash('sha256').update('pk').digest('hex');
    const last = sampleLines('m1a-1.jsonl').length + 1;
    const marked = milestone({
      'm1a-1.jsonl': `${sampleLines('m1a-1.jsonl').join('\n')}\n${line(last - 1, 'output', key, 'hex-across-lines')}\n`,
      'm1a-2.jsonl': journey('M1a-2: SAMPLE second', ['output', key]),
    });
    assert.deepEqual(problemsOf(marked), []);
    const unmarked = milestone({
      'm1a-1.jsonl': `${sampleLines('m1a-1.jsonl').join('\n')}\n${line(last - 1, 'output', key)}\n`,
      'm1a-2.jsonl': journey('M1a-2: SAMPLE second', ['output', key]),
    });
    assert.match(problemsOf(unmarked)[0], /^m1a-2\.jsonl:2: hex run of 96 .* across the records on m1a-1\.jsonl:\d+ - m1a-2\.jsonl:2/);
  });

  it('checks the chapter titles joined, with a space (Bearer and its value split over two titles)', () => {
    const dir = milestone({ 'm1a-1.jsonl': journey('M1a-1: SAMPLE first Bearer', ['caption', 'SAMPLE']), 'm1a-2.jsonl': journey('M1a-2: SAMPLE second', ['caption', 'SAMPLE']) });
    assert.deepEqual(problemsOf(dir), ['m1a-2.jsonl:1: Bearer credential across the chapter titles on m1a-1.jsonl:1 - m1a-2.jsonl:1 (titles joined)']);
  });

  it('checks the chapter titles joined directly (a --secret-env value split over two titles)', () => {
    const secrets = new Map([['DEMO_PW', 'journey-oneM1a-2']]);
    const dir = milestone({ 'm1a-1.jsonl': journey('M1a-1: SAMPLE journey-one', ['caption', 'SAMPLE']), 'm1a-2.jsonl': journey('M1a-2: SAMPLE two', ['caption', 'SAMPLE']) });
    assert.deepEqual(problemsOf(dir, { secrets }), ['m1a-2.jsonl:1: the value of DEMO_PW across the chapter titles on m1a-1.jsonl:1 - m1a-2.jsonl:1 (titles joined)']);
  });
});

describe('names and manifest (§6.2)', () => {
  const manifest = (m) => (typeof m === 'string' ? m : JSON.stringify(m));
  const withManifest = (m, extra = {}) => milestone({ 'milestone.json': manifest(m), ...extra });
  const M = 'milestone.json: ';

  it('refuses a bad milestone id, without echoing it', () => {
    for (const id of ['M6', 'M0', 'm1a', 'M1c', 'M1ab', 'M1a ', 'eyJsecretvalue', 5, null]) {
      const p = problemsOf(withManifest({ milestone: id, journeys: ['M1a-1', 'M1a-2'] }));
      assert.ok(p.includes(`${M}"milestone" is not a milestone id (^M[1-5][ab]?$)`), `${id}: ${p}`);
      if (typeof id === 'string' && id.length > 3) assert.ok(!p.join('\n').includes(id), p.join('\n'));
    }
  });

  it('refuses a missing key, an unknown key (not named), a repeated key, not JSON and not an object', () => {
    assert.deepEqual(problemsOf(withManifest({ journeys: ['M1a-1', 'M1a-2'] })).filter((p) => p.startsWith(M)), [`${M}missing key "milestone"`]);
    assert.deepEqual(problemsOf(withManifest({ milestone: 'M1a' })).filter((p) => p.startsWith(M)), [`${M}missing key "journeys"`]);
    const unknown = problemsOf(withManifest({ milestone: 'M1a', journeys: ['M1a-1', 'M1a-2'], 'secret-key-name-77': 1 }));
    assert.deepEqual(unknown, [`${M}1 unknown key(s) (allowed: milestone, journeys)`]);
    assert.deepEqual(problemsOf(withManifest('{"milestone":"M1a","milestone":"M1a","journeys":["M1a-1","M1a-2"]}')), [`${M}key "milestone" appears 2 times`]);
    assert.deepEqual(problemsOf(withManifest('{"milestone": eyJsecret}')).filter((p) => p.startsWith(M)), [`${M}not JSON at character 15`]);
    assert.deepEqual(problemsOf(withManifest('["M1a"]')).filter((p) => p.startsWith(M)), [`${M}must be a JSON object {"milestone":"M1a","journeys":["M1a-1",...]}`]);
    assert.deepEqual(parseManifest(Buffer.from([0xff])), { problems: ['not valid UTF-8'] });
  });

  it('refuses an empty list, a list that is not one, a bad journey id and a repeated one', () => {
    assert.deepEqual(problemsOf(withManifest({ milestone: 'M1a', journeys: [] })).filter((p) => p.startsWith(M)), [`${M}"journeys" is empty: a milestone lists at least one journey`]);
    assert.deepEqual(problemsOf(withManifest({ milestone: 'M1a', journeys: 'M1a-1' })).filter((p) => p.startsWith(M)), [`${M}"journeys" must be a list of journey ids`]);
    for (const id of ['M1a-0', 'M1a-01', 'M1a-x', 'M1a', 'm1a-1', 'M1a-1 ', 7]) {
      assert.deepEqual(problemsOf(withManifest({ milestone: 'M1a', journeys: ['M1a-1', id] })).filter((p) => p.startsWith(M)), [`${M}journeys[1] is not a journey id (^M[1-5][ab]?-[1-9][0-9]*$)`], String(id));
    }
    assert.deepEqual(problemsOf(withManifest({ milestone: 'M1a', journeys: ['M1a-1', 'M1a-2', 'M1a-1'] })), [`${M}journeys[2] (M1a-1) repeats journeys[0]: each journey is listed once`]);
  });

  it('refuses a journey id of another milestone', () => {
    for (const id of ['M1b-2', 'M1-2', 'M2-2', 'M1a2-2']) {
      const p = problemsOf(withManifest({ milestone: 'M1a', journeys: ['M1a-1', id] })).filter((x) => x.startsWith(M));
      if (id === 'M1a2-2') assert.deepEqual(p, [`${M}journeys[1] is not a journey id (^M[1-5][ab]?-[1-9][0-9]*$)`]);
      else assert.deepEqual(p, [`${M}journeys[1] (${id}) is not a journey of M1a: its id must start with M1a-`]);
    }
    // M1a-2 under M1: the prefix is "M1-", not "M1".
    const m1 = join(TMP, 'm1-case');
    mkdirSync(join(m1, 'm1'), { recursive: true });
    writeFileSync(join(m1, 'm1', 'milestone.json'), JSON.stringify({ milestone: 'M1', journeys: ['M1a-2'] }));
    assert.deepEqual(problemsOf(join(m1, 'm1')).filter((x) => x.startsWith(M)), [`${M}journeys[0] (M1a-2) is not a journey of M1: its id must start with M1-`]);
  });

  it('refuses a directory not named the lower case of the milestone id', () => {
    const wrong = milestone({}, 'm1b');
    assert.deepEqual(problemsOf(wrong), [`${wrong}: the directory name is not m1a, the lower case of the milestone id M1a`]);
    const upper = milestone({}, 'M1a');
    assert.deepEqual(problemsOf(upper), [`${upper}: the directory name is not m1a, the lower case of the milestone id M1a`]);
    const noManifest = milestone({ 'milestone.json': null }, 'demo');
    assert.ok(problemsOf(noManifest).includes(`${noManifest}: the directory name is not a lower-case milestone id (such as m1a or m2)`));
  });

  it('refuses a missing manifest, a missing listed file and an unlisted file', () => {
    assert.deepEqual(problemsOf(milestone({ 'milestone.json': null })), ['milestone.json: missing: a milestone directory holds its manifest']);
    assert.deepEqual(problemsOf(milestone({ 'm1a-2.jsonl': null })), ['m1a-2.jsonl: missing: milestone.json lists M1a-2']);
    // A journey file name is printed; any other name by its place in the
    // sorted listing (m1a-1.jsonl, m1a-2.jsonl, milestone.json and it).
    for (const [name, shownAs] of [['m1a-3.jsonl', 'm1a-3.jsonl'], ['notes.txt', '<entry 4>'], ['.gitkeep', '<entry 1>'], ['README.md', '<entry 1>']]) {
      assert.deepEqual(problemsOf(milestone({ [name]: journey('M1a-3: SAMPLE third') })), [`${shownAs}: not listed in milestone.json: a milestone directory holds only its manifest and the files of the journeys it lists`], name);
    }
  });

  it('refuses a file whose name is not its journey id\'s', () => {
    const dir = milestone({ 'm1a-2.jsonl': null, 'M1a-2.jsonl': readFileSync(join(SAMPLE_M1A, 'm1a-2.jsonl')) });
    assert.deepEqual(problemsOf(dir), [
      'm1a-2.jsonl: missing: milestone.json lists M1a-2',
      '<entry 1>: not listed in milestone.json: a milestone directory holds only its manifest and the files of the journeys it lists',
      '<entry 1>:1: the chapter names journey M1a-2, whose file is m1a-2.jsonl, not this one',
    ]);
    // The chapter must name the file's journey.
    assert.deepEqual(problemsOf(milestone({ 'm1a-2.jsonl': journey('M1a-1: SAMPLE twice', ['caption', 'SAMPLE']) })), ["m1a-2.jsonl:1: the chapter names journey M1a-1, not this file's M1a-2"]);
    // Every journey file must have its chapter.
    assert.deepEqual(problemsOf(milestone({ 'm1a-2.jsonl': transcript(['caption', 'SAMPLE']) })), ['m1a-2.jsonl:1: a journey file of a milestone opens with its chapter, at step 0']);
  });

  it('refuses an empty journey file', () => {
    assert.deepEqual(problemsOf(milestone({ 'm1a-2.jsonl': '' })), ['m1a-2.jsonl:1: empty transcript: it needs at least one record']);
  });

  it('refuses a nested directory', () => {
    const dir = milestone();
    mkdirSync(join(dir, 'm1a-3.jsonl'));
    mkdirSync(join(dir, 'nested'));
    assert.deepEqual(problemsOf(dir), [
      'm1a-3.jsonl: a nested directory: a milestone directory holds only milestone.json and its journey files',
      '<entry 5>: a nested directory: a milestone directory holds only milestone.json and its journey files',
    ]);
  });

  it('refuses a symlink, for a journey file, the manifest, an unlisted name and the directory itself, and never follows it', () => {
    const outside = join(TMP, 'outside.jsonl');
    writeFileSync(outside, transcript(['output', `token ${JWT}`]));
    const dir = milestone();
    unlinkSync(join(dir, 'm1a-2.jsonl'));
    symlinkSync(join(SAMPLE_M1A, 'm1a-2.jsonl'), join(dir, 'm1a-2.jsonl'));
    symlinkSync(outside, join(dir, 'm1a-3.jsonl'));
    const sym = 'a symlink: a milestone directory holds only regular files, and symlinks are not followed';
    assert.deepEqual(problemsOf(dir), [`m1a-2.jsonl: ${sym}`, `m1a-3.jsonl: ${sym}`]);
    assert.deepEqual(checkMilestone(dir).notes, [`${dir}: the joined checks were not run: a listed journey file is missing or unreadable`]);
    const man = milestone();
    unlinkSync(join(man, 'milestone.json'));
    symlinkSync(join(SAMPLE_M1A, 'milestone.json'), join(man, 'milestone.json'));
    assert.deepEqual(problemsOf(man), [`milestone.json: ${sym}`]);
    const linkRoot = join(TMP, 'dir-link');
    mkdirSync(linkRoot);
    symlinkSync(SAMPLE_M1A, join(linkRoot, 'm1a'));
    for (const arg of [join(linkRoot, 'm1a'), `${join(linkRoot, 'm1a')}/`]) {
      assert.deepEqual(problemsOf(arg), [`${arg}: a symlink: a milestone directory must be a directory, not a link to one`]);
    }
  });

  it('reads a journey file without following a symlink, even one that appeared after the lstat', () => {
    const link = join(TMP, 'late-link.jsonl');
    symlinkSync(join(SAMPLE_M1A, 'm1a-1.jsonl'), link);
    assert.throws(() => readNoFollow(link), (e) => e.code === 'ELOOP');
    assert.throws(() => readNoFollow(TMP), (e) => e.code === 'not a regular file');
    assert.deepEqual(readNoFollow(join(SAMPLE_M1A, 'm1a-1.jsonl')), readFileSync(join(SAMPLE_M1A, 'm1a-1.jsonl')));
  });

  it('with a bad manifest, still checks every .jsonl file alone, and skips the joined checks', () => {
    const dir = milestone({ 'milestone.json': '{}', 'm1a-2.jsonl': journey('M1a-2: SAMPLE second', ['output', `token ${JWT}`]), 'other.jsonl': transcript(['caption', 'x']) });
    assert.deepEqual(problemsOf(dir), [
      `${M}missing key "milestone"`,
      `${M}missing key "journeys"`,
      '<entry 4>: neither milestone.json nor a journey file (<lower-case journey id>.jsonl)',
      'm1a-2.jsonl:2: JWT-shaped string in "text"',
      '<entry 4>:1: a journey file of a milestone opens with its chapter, at step 0',
    ]);
    const r = checkMilestone(dir);
    assert.equal(r.files, 3);
    assert.deepEqual(r.notes, [`${dir}: the joined checks were not run: the manifest is missing or bad`]);
  });

  it('refuses a path that is not a directory, or does not exist', () => {
    assert.deepEqual(problemsOf(join(TMP, 'no-such-m1a')), [`${join(TMP, 'no-such-m1a')}: cannot read: ENOENT`]);
    assert.deepEqual(problemsOf(SAMPLE), [`${SAMPLE}: not a directory`]);
  });
});

describe('check-milestone CLI', () => {
  const cli = (args, env = {}) => spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8', env: { PATH: process.env.PATH, ...env } });

  it('exits 0 on the sample milestone, with the test keys, and prints a summary', () => {
    const r = cli(['check-milestone', '--secret-file', KEY_FILE, SAMPLE_M1A]);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stderr, '');
    assert.match(r.stdout, /^transcript check-milestone: 1 director\(ies\), 2 journey file\(s\), 10 valid record\(s\), 0 director\(ies\) with errors\n$/);
  });

  it('exits 2 with no directory, so a glob that matched nothing fails, and on a usage error', () => {
    const r = cli(['check-milestone']);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /no milestone directory given/);
    assert.equal(cli(['check-milestone', '--secret-file', KEY_FILE]).status, 2);
    assert.equal(cli(['check-milestone', '--all', SAMPLE_M1A]).status, 2);
    assert.equal(cli(['check-milestone', '--secret-env', 'UNSET_X', SAMPLE_M1A]).status, 2);
  });

  it('carries on across directories, after a missing one and a bad manifest', () => {
    const bad = milestone({ 'milestone.json': '{"milestone":"M1a","journeys":[]}', 'm1a-2.jsonl': journey('M1a-2: SAMPLE', ['output', 'Bearer abc123']) });
    const missing = join(TMP, 'missing-m2');
    const r = cli(['check-milestone', missing, bad, SAMPLE_M1A]);
    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes(`${missing}: cannot read: ENOENT`), r.stderr);
    assert.ok(r.stderr.includes(`${bad}/milestone.json: "journeys" is empty: a milestone lists at least one journey`), r.stderr);
    assert.ok(r.stderr.includes(`${bad}/m1a-2.jsonl:2: Bearer credential in "text"`), r.stderr);
    assert.ok(r.stderr.includes(`${bad}: the joined checks were not run: the manifest is missing or bad`), r.stderr);
    assert.match(r.stdout, /3 director\(ies\), 4 journey file\(s\), \d+ valid record\(s\), 2 director\(ies\) with errors/);
  });

  it('main() is callable in process', () => {
    const out = [];
    const err = [];
    assert.equal(main(['check-milestone', SAMPLE_M1A], { out: (s) => out.push(s), error: (s) => err.push(s) }), 0);
    assert.deepEqual(err, []);
    assert.equal(out.length, 1);
  });

  it('never echoes the input: titles, records, manifest values and keys, file names', () => {
    const SECRET_ENV = 'dummy-env-secret-987654';
    const SECRET_KEY = 'secret-manifest-key-4321';
    const SECRET_NAME = 'tok en=SECRETNAME77.jsonl';
    const [a, b] = [JWT.slice(0, 33), JWT.slice(33)];
    const bad = milestone({
      'milestone.json': JSON.stringify({ milestone: 'M1a', journeys: ['M1a-1', 'M1a-2', 'M1a-x-eyJsecretid'], [SECRET_KEY]: SECRET_ENV }),
      'm1a-1.jsonl': journey(`M1a-1: ${JWT}`, ['output', `pw ${SECRET_ENV}`], ['output', `token ${a}`]),
      'm1a-2.jsonl': journey(`M1a-2: ${SECRET_ENV}`, ['output', b]),
      [SECRET_NAME]: 'x',
    });
    const good = milestone({
      'm1a-1.jsonl': journey('M1a-1: SAMPLE Bearer', ['output', `token ${a}`]),
      'm1a-2.jsonl': journey('M1a-2: SAMPLE', ['output', b]),
    });
    const r = cli(['check-milestone', '--secret-env', 'DUMMY', bad, good], { DUMMY: SECRET_ENV });
    assert.equal(r.status, 1);
    const printed = r.stdout + r.stderr;
    assert.ok(printed.includes(`${good}/m1a-2.jsonl:2: JWT-shaped string across the records on m1a-1.jsonl:2 - m1a-2.jsonl:2 (chapters removed)`), printed);
    assert.ok(printed.includes(`${good}/m1a-2.jsonl:1: Bearer credential across the chapter titles on m1a-1.jsonl:1 - m1a-2.jsonl:1 (titles joined)`), printed);
    assert.ok(printed.includes(`${bad}/<entry `), printed);
    for (const needle of [JWT, JWT.slice(0, 16), b, SECRET_ENV, SECRET_ENV.slice(0, 12), SECRET_KEY, 'SECRETNAME77', 'eyJsecretid']) {
      assert.ok(!printed.includes(needle), `printed ${needle}:\n${printed}`);
    }
  });
});

describe('the sample directory', () => {
  it('holds the sample transcript and the sample milestone only', () => {
    assert.deepEqual(readdirSync(join(HERE, 'sample')).sort(), ['m1a', 'sample.transcript.jsonl']);
  });
});

// Review follow-ups of #219 (the lead's items and the automated review).
const ESC = String.fromCharCode(27);
const CR = String.fromCharCode(13);
const LF = String.fromCharCode(10);
const RLO = String.fromCharCode(0x202e);
const cliRun = (args, { env = {}, cwd } = {}) => spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8', cwd, env: { PATH: process.env.PATH, ...env } });

// An output record of exactly `bytes` bytes as a line of a journey file at
// `step`: lines of 100 `ch` characters, the last one padded (at most 120).
function outputOfBytes(step, bytes, ch = 'y') {
  const size = (t) => Buffer.byteLength(line(step, 'output', t));
  let text = ch;
  let last = 1;
  while (size(text) < bytes) {
    if (last >= 100 && bytes - size(text) >= 3) {
      text += `${LF}${ch}`;
      last = 1;
    } else {
      text += ch;
      last++;
    }
  }
  assert.equal(size(text), bytes);
  return line(step, 'output', text);
}

describe('the joined stream in milestone mode (lead item 1)', () => {
  // m1a-1: its chapter and 11 captions; m1a-2: its chapter, then a record
  // of `bytes` bytes at step 1, which the join renumbers to step 13.
  const capDir = (bytes) =>
    milestone({
      'm1a-1.jsonl': journey('M1a-1: SAMPLE first', ...Array.from({ length: 11 }, (_, i) => ['caption', `SAMPLE ${i}`])),
      'm1a-2.jsonl': `${line(0, 'chapter', 'M1a-2: SAMPLE second')}\n${outputOfBytes(1, bytes)}\n`,
    });

  it(`refuses a record that renumbering pushes over ${MAX_RECORD_BYTES} bytes, at its file and line`, () => {
    const dir = capDir(MAX_RECORD_BYTES);
    // Alone, each file is valid.
    for (const f of ['m1a-1.jsonl', 'm1a-2.jsonl']) assert.deepEqual(validateTranscript(readFileSync(join(dir, f))).errors, [], f);
    assert.deepEqual(problemsOf(dir), [`m1a-2.jsonl:2: record longer than ${MAX_RECORD_BYTES} bytes (in the joined milestone stream, as step 13)`]);
    assert.equal(checkMilestone(dir).joined, null);
  });

  it('accepts the same record one byte shorter', () => {
    const r = checkMilestone(capDir(MAX_RECORD_BYTES - 1));
    assert.deepEqual(r.problems, []);
    assert.equal(r.joined[13].step, 13);
  });

  it('when a file has errors, still checks the pair across the boundary from every parsed record', () => {
    const dir = milestone({ 'm1a-1.jsonl': journey('M1a-1: SAMPLE first', ['caption', 'at 10:15:00'], ['output', `sig: ${B64.slice(0, 84)}`]) });
    assert.deepEqual(problemsOf(dir), [
      'm1a-1.jsonl:2: timestamp-like value (time of day) in "text"',
      'm1a-2.jsonl:1: base64url run of 86 or more characters (signature-sized) across the records on m1a-1.jsonl:3 - m1a-2.jsonl:1 (texts joined)',
    ]);
  });

  it('tells the joined pass "(texts joined)" from the chapter-stripped pass "(chapters removed)"', () => {
    const [a, b] = [JWT.slice(0, 33), JWT.slice(33)];
    const joinedPass = problemsOf(milestone({ 'm1a-1.jsonl': journey('M1a-1: SAMPLE first', ['output', `sig: ${B64.slice(0, 84)}`]) }));
    const strippedPass = problemsOf(milestone({ 'm1a-1.jsonl': journey('M1a-1: SAMPLE first', ['output', `token ${a}`]), 'm1a-2.jsonl': journey('M1a-2: SAMPLE second', ['output', b]) }));
    assert.equal(joinedPass.length, 1);
    assert.equal(strippedPass.length, 1);
    assert.match(joinedPass[0], / \(texts joined\)$/);
    assert.match(strippedPass[0], / \(chapters removed\)$/);
  });
});

describe('the manifest\'s limits (lead items 2 and 3)', () => {
  const M = 'milestone.json: ';

  it('reports a manifest too deeply nested to read, without echoing it, and goes on to the next directory', () => {
    const deep = `{"milestone":"M1a","journeys":${'['.repeat(30000)}`;
    assert.deepEqual(parseManifest(Buffer.from(deep)), { problems: ['too deeply nested to read: a manifest is one object holding a list'] });
    const dir = milestone({ 'milestone.json': deep });
    assert.deepEqual(problemsOf(dir), [`${M}too deeply nested to read: a manifest is one object holding a list`]);
    const r = cliRun(['check-milestone', dir, SAMPLE_M1A]);
    assert.equal(r.status, 1);
    assert.match(r.stdout, /2 director\(ies\), 4 journey file\(s\), 20 valid record\(s\), 1 director\(ies\) with errors/);
    assert.ok(!r.stderr.includes('[[[['), r.stderr.slice(0, 500));
  });

  it(`reads a manifest of up to ${MAX_MANIFEST_BYTES} bytes, and refuses a larger one unread`, () => {
    const body = JSON.stringify({ milestone: 'M1a', journeys: ['M1a-1', 'M1a-2'] });
    const padded = (n) => body + ' '.repeat(n - body.length);
    assert.deepEqual(problemsOf(milestone({ 'milestone.json': padded(MAX_MANIFEST_BYTES) })), []);
    const too = `${M}larger than ${MAX_MANIFEST_BYTES} bytes (64 KiB): a manifest lists journey ids only`;
    assert.deepEqual(problemsOf(milestone({ 'milestone.json': padded(MAX_MANIFEST_BYTES + 1) })), [too]);
    assert.deepEqual(parseManifest(Buffer.from(padded(MAX_MANIFEST_BYTES + 1))), { problems: [too.slice(M.length)] });
    assert.throws(() => readNoFollow(join(SAMPLE_M1A, 'milestone.json'), 10), (e) => e.code === 'too large');
  });

  it('caps the manifest at 64 KiB, and does not read a larger one (a sparse 3 GiB file)', () => {
    assert.equal(MAX_MANIFEST_BYTES, 64 * 1024);
    const dir = milestone();
    truncateSync(join(dir, 'milestone.json'), 3 * 2 ** 30);
    assert.deepEqual(problemsOf(dir), [`${M}larger than ${MAX_MANIFEST_BYTES} bytes (64 KiB): a manifest lists journey ids only`]);
  });

  it(`reports at most ${MAX_REPORTED_ENTRIES} bad entries, then how many more`, () => {
    const bad = (n) => problemsOf(milestone({ 'milestone.json': JSON.stringify({ milestone: 'M1a', journeys: ['M1a-1', 'M1a-2', ...Array.from({ length: n }, (_, i) => `M2-${i + 1}`)] }) }));
    const twenty = bad(MAX_REPORTED_ENTRIES);
    assert.equal(twenty.length, MAX_REPORTED_ENTRIES);
    assert.equal(twenty.at(-1), `${M}journeys[21] (M2-20) is not a journey of M1a: its id must start with M1a-`);
    const more = bad(MAX_REPORTED_ENTRIES + 5);
    assert.equal(more.length, MAX_REPORTED_ENTRIES + 1);
    assert.equal(more.at(-2), `${M}journeys[21] (M2-20) is not a journey of M1a: its id must start with M1a-`);
    assert.equal(more.at(-1), `${M}... and 5 more bad entries in "journeys"`);
  });

  it(`reports at most ${MAX_REPORTED_ENTRIES} listed journeys with no file, then how many more`, () => {
    const dir = milestone({ 'milestone.json': JSON.stringify({ milestone: 'M1a', journeys: Array.from({ length: 25 }, (_, i) => `M1a-${i + 1}`) }) });
    const p = problemsOf(dir);
    assert.equal(p.length, MAX_REPORTED_ENTRIES + 1);
    assert.equal(p[0], 'm1a-3.jsonl: missing: milestone.json lists M1a-3');
    assert.equal(p.at(-2), 'm1a-22.jsonl: missing: milestone.json lists M1a-22');
    assert.equal(p.at(-1), `${dir}: ... and 3 more listed journeys have no file`);
  });
});

describe('the title length counts code points (lead item 5)', () => {
  it('80 code points with astral characters pass, 81 fail', () => {
    const emoji = String.fromCodePoint(0x1f600);
    const title = (n) => `M1a-1: ${emoji.repeat(n - 7)}`;
    assert.equal(Array.from(title(80)).length, 80);
    assert.ok(title(80).length > 80, 'more UTF-16 units than code points');
    assert.deepEqual(errorsOf(journey(title(80))), []);
    assert.deepEqual(errorsOf(journey(title(81))), [{ line: 1, message: 'a chapter is at most 80 characters (code points), this one is 81' }]);
  });
});

describe('names in messages (lead item 7, review finding a)', () => {
  it('printableName escapes control and bidirectional characters, line feeds included', () => {
    assert.equal(printableName(`a${ESC}[31mb${CR}c${LF}d${RLO}e`), 'a<U+001B>[31mb<U+000D>c<U+000A>d<U+202E>e');
    assert.equal(printableName('plain/m1a'), 'plain/m1a');
  });

  it('checkMilestone names a directory through printableName when no label is given', () => {
    const bad = join(TMP, `missing${ESC}[2J`);
    assert.deepEqual(checkMilestone(bad).problems, [{ path: printableName(bad), line: null, message: 'cannot read: ENOENT' }]);
    assert.ok(!printableName(bad).includes(ESC));
  });

  it('check and check-milestone print a path with control characters escaped', () => {
    const parent = join(TMP, `esc${ESC}[31m${CR}x`);
    mkdirSync(parent);
    cpSync(SAMPLE_M1A, join(parent, 'm1a'), { recursive: true });
    writeFileSync(join(parent, 'm1a', 'm1a-2.jsonl'), journey('M1a-2: SAMPLE', ['output', 'Bearer abc123']));
    const shownParent = printableName(parent);
    const m = cliRun(['check-milestone', join(parent, 'm1a')]);
    const c = cliRun(['check', join(parent, 'm1a', 'm1a-2.jsonl'), join(parent, 'missing.jsonl')]);
    const s = cliRun(['check', '--secret-file', join(parent, 'missing.json'), SAMPLE]);
    assert.ok(m.stderr.includes(`${shownParent}/m1a/m1a-2.jsonl:2: Bearer credential in "text"`), m.stderr);
    assert.ok(c.stderr.includes(`${shownParent}/m1a/m1a-2.jsonl:2: Bearer credential in "text"`), c.stderr);
    assert.ok(c.stderr.includes(`${shownParent}/missing.jsonl: cannot read: ENOENT`), c.stderr);
    assert.equal(s.status, 2);
    assert.ok(s.stderr.includes(`--secret-file ${shownParent}/missing.json: cannot read`), s.stderr);
    for (const r of [m, c, s]) assert.ok(!(r.stdout + r.stderr).includes(ESC) && !(r.stdout + r.stderr).includes(CR), JSON.stringify(r.stderr));
  });

  it('prints only recognized entry names: any other entry by its place in the listing', () => {
    const SECRET = 'hunter2-not-real-77';
    const dir = milestone({ [SECRET]: 'x', [JWT]: 'x' });
    const r = cliRun(['check-milestone', '--secret-env', 'S', dir], { env: { S: SECRET } });
    assert.equal(r.status, 1);
    // Sorted: the JWT name, the secret, m1a-1.jsonl, m1a-2.jsonl, milestone.json.
    assert.ok(r.stderr.includes(`${dir}/<entry 1>: not listed in milestone.json`), r.stderr);
    assert.ok(r.stderr.includes(`${dir}/<entry 2>: not listed in milestone.json`), r.stderr);
    for (const needle of [SECRET, JWT.slice(0, 20)]) assert.ok(!(r.stdout + r.stderr).includes(needle), r.stderr);
  });

  it('never prints a recognized name, a listed file\'s name or a path argument that matches a secret value', () => {
    const name = 'm1a-9.jsonl';
    const dir = milestone({ [name]: journey('M1a-9: SAMPLE nine') });
    const r = cliRun(['check-milestone', '--secret-env', 'S', dir], { env: { S: name } });
    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes(`${dir}/<entry 3>: not listed in milestone.json`), r.stderr);
    assert.ok(!(r.stdout + r.stderr).includes(name), r.stderr);
    const listedMissing = milestone({ 'm1a-2.jsonl': null });
    const l = cliRun(['check-milestone', '--secret-env', 'S', listedMissing], { env: { S: 'm1a-2.jsonl' } });
    assert.ok(l.stderr.includes(`${listedMissing}/<listed file 2>: missing: milestone.json lists journeys[1]`), l.stderr);
    assert.ok(!l.stderr.includes('m1a-2.jsonl'), l.stderr);
    // A journey file whose name matches: never in a window message either.
    const across = milestone({ 'm1a-1.jsonl': journey('M1a-1: SAMPLE first', ['output', `token ${JWT.slice(0, 33)}`]), 'm1a-2.jsonl': journey('M1a-2: SAMPLE second', ['output', JWT.slice(33)]) });
    const w = cliRun(['check-milestone', '--secret-env', 'S', across], { env: { S: 'm1a-2.jsonl' } });
    assert.ok(w.stderr.includes(`${across}/<entry 2>:2: JWT-shaped string across the records on m1a-1.jsonl:2 - <entry 2>:2 (chapters removed)`), w.stderr);
    assert.ok(!w.stderr.includes('m1a-2.jsonl'), w.stderr);
    const SECRET = 'path-secret-55555';
    const root = join(TMP, SECRET);
    mkdirSync(root);
    cpSync(SAMPLE_M1A, join(root, 'm1a'), { recursive: true });
    writeFileSync(join(root, 'm1a', 'extra.txt'), 'x');
    for (const args of [['check-milestone', SAMPLE_M1A, join(root, 'm1a')], ['check', SAMPLE, join(root, 'missing.jsonl')]]) {
      const a = cliRun([args[0], '--secret-env', 'S', ...args.slice(1)], { env: { S: SECRET } });
      assert.equal(a.status, 1);
      assert.ok(a.stderr.includes('<argument 2>'), a.stderr);
      assert.ok(!(a.stdout + a.stderr).includes(SECRET), a.stderr);
    }
  });
});

describe('records refused for their fields keep their place (review finding b)', () => {
  const [a, b] = [JWT.slice(0, 33), JWT.slice(33)];

  it('in a single file: a value split over a record with an unknown or a missing field is found', () => {
    const extra = `${JSON.stringify({ step: 0, type: 'output', text: `token ${a}`, extra: 1 })}\n${line(1, 'output', b)}\n`;
    assert.deepEqual(errorsOf(extra), [
      { line: 1, message: '1 unknown field(s) (allowed: step, type, text, allow)' },
      { line: 2, message: 'JWT-shaped string across the records on lines 1-2 (texts joined)' },
    ]);
    const noType = `${JSON.stringify({ step: 0, text: `token ${a}` })}\n${line(1, 'output', b)}\n`;
    assert.deepEqual(errorsOf(noType), [
      { line: 1, message: 'missing field "type"' },
      { line: 2, message: 'JWT-shaped string across the records on lines 1-2 (texts joined)' },
    ]);
    // Never in the returned records.
    assert.deepEqual(check(`${JSON.stringify({ step: 0, type: 'output', text: 'x', extra: 1 })}\n`).records, []);
  });

  it('across a journey boundary: the chapter-stripped pass pairs the right neighbours', () => {
    const dir = milestone({
      'm1a-1.jsonl': `${line(0, 'chapter', 'M1a-1: SAMPLE first')}\n${line(1, 'caption', 'SAMPLE')}\n${JSON.stringify({ step: 2, type: 'output', text: `token ${a}`, extra: 1 })}\n`,
      'm1a-2.jsonl': journey('M1a-2: SAMPLE second', ['output', b]),
    });
    assert.deepEqual(problemsOf(dir), [
      'm1a-1.jsonl:3: 1 unknown field(s) (allowed: step, type, text, allow)',
      'm1a-2.jsonl:2: JWT-shaped string across the records on m1a-1.jsonl:3 - m1a-2.jsonl:2 (chapters removed)',
    ]);
  });
});

describe('reading without following a link, on every platform (review finding c)', () => {
  it('refuses a symlink at lstat, and a file replaced between the lstat and the open', () => {
    const dir = join(TMP, 'swap');
    mkdirSync(dir);
    const target = join(dir, 'm1a-1.jsonl');
    const other = join(dir, 'other.jsonl');
    const reset = () => {
      rmSync(target, { force: true });
      writeFileSync(target, 'original\n');
      writeFileSync(other, 'other\n');
    };
    reset();
    assert.equal(readNoFollow(target).toString(), 'original\n');
    // Another regular file renamed over it: no O_NOFOLLOW can see that, the
    // device and inode comparison does.
    assert.throws(() => readNoFollow(target, Infinity, { beforeOpen: () => renameSync(other, target) }), (e) => e.code === 'changed');
    // A symlink put in its place: O_NOFOLLOW refuses it where Node has it
    // (ELOOP), the comparison everywhere else ('changed').
    reset();
    assert.throws(
      () =>
        readNoFollow(target, Infinity, {
          beforeOpen: () => {
            unlinkSync(target);
            symlinkSync(other, target);
          },
        }),
      (e) => e.code === 'ELOOP' || e.code === 'changed',
    );
    // A symlink already there is refused by the lstat.
    assert.throws(() => readNoFollow(target), (e) => e.code === 'ELOOP');
  });
});

describe('the directory\'s own name (review finding d)', () => {
  it('is taken from the resolved path: ".", "m1a/", "m1a/." and "./m1a" pass', () => {
    const root = join(TMP, 'dot');
    mkdirSync(root);
    cpSync(SAMPLE_M1A, join(root, 'm1a'), { recursive: true });
    assert.equal(cliRun(['check-milestone', '.'], { cwd: join(root, 'm1a') }).status, 0);
    for (const arg of ['m1a/', 'm1a/.', './m1a', 'm1a//']) {
      const r = cliRun(['check-milestone', arg], { cwd: root });
      assert.equal(r.status, 0, `${arg}: ${r.stderr}`);
    }
  });

  it('still refuses a symlinked directory, however the path ends', () => {
    const root = join(TMP, 'dot-link');
    mkdirSync(root);
    symlinkSync(SAMPLE_M1A, join(root, 'm1a'));
    for (const arg of ['m1a', 'm1a/', 'm1a/.']) {
      const r = cliRun(['check-milestone', arg], { cwd: root });
      assert.equal(r.status, 1, arg);
      assert.match(r.stderr, /a symlink: a milestone directory must be a directory, not a link to one/, arg);
    }
  });
});

describe('journey ids in messages (round 3, lead item 1)', () => {
  const PIN = '98765432';
  const D100 = '1'.repeat(100);
  const D110 = '2'.repeat(110);
  const manifest = (...journeys) => JSON.stringify({ milestone: 'M1a', journeys });
  const run = (dir, env = {}) => cliRun(['check-milestone', ...(env.PIN ? ['--secret-env', 'PIN'] : []), dir], { env });
  const leaks = (r, ...values) => values.filter((v) => (r.stdout + r.stderr).includes(v));

  it('leaves out an id that matches a --secret-env value, by its place in the list', () => {
    const bad = run(milestone({ 'milestone.json': manifest('M1a-1', 'M1a-2', `M1a-${PIN}`, `M1a-${PIN}`, `M1b-${PIN}`, 'M1b-7') }), { PIN });
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /milestone\.json: journeys\[3\] repeats journeys\[2\]: each journey is listed once\n/);
    assert.match(bad.stderr, /milestone\.json: journeys\[4\] is not a journey of M1a: its id must start with M1a-\n/);
    // An id that matches nothing is still printed.
    assert.match(bad.stderr, /milestone\.json: journeys\[5\] \(M1b-7\) is not a journey of M1a/);
    const missing = milestone({ 'milestone.json': manifest('M1a-1', 'M1a-2', `M1a-${PIN}`, 'M1a-4') });
    const m = run(missing, { PIN });
    assert.ok(m.stderr.includes(`${missing}/<listed file 3>: missing: milestone.json lists journeys[2]\n`), m.stderr);
    assert.ok(m.stderr.includes(`${missing}/m1a-4.jsonl: missing: milestone.json lists M1a-4\n`), m.stderr);
    for (const r of [bad, m]) assert.deepEqual(leaks(r, PIN), [], r.stderr);
  });

  it('leaves out a 100-digit and a 110-digit id (a hex run of 96 or more)', () => {
    const bad = run(milestone({ 'milestone.json': manifest('M1a-1', 'M1a-2', `M1a-${D100}`, `M1a-${D100}`, `M1b-${D110}`) }));
    assert.match(bad.stderr, /journeys\[3\] repeats journeys\[2\]/);
    assert.match(bad.stderr, /journeys\[4\] is not a journey of M1a/);
    const missing = milestone({ 'milestone.json': manifest('M1a-1', 'M1a-2', `M1a-${D100}`, `M1a-${D110}`) });
    const m = run(missing);
    assert.ok(m.stderr.includes(`${missing}/<listed file 3>: missing: milestone.json lists journeys[2]\n`), m.stderr);
    assert.ok(m.stderr.includes(`${missing}/<listed file 4>: missing: milestone.json lists journeys[3]\n`), m.stderr);
    for (const r of [bad, m]) assert.deepEqual(leaks(r, D100.slice(0, 20), D110.slice(0, 20)), [], r.stderr);
  });

  it('leaves out the ids of an over-long chapter, or of a chapter or a file name that matches a secret value', () => {
    const hidden = "m1a-1.jsonl:1: the chapter names another journey than this file's (the ids are not shown: one matches a secret rule or value)";
    const long = milestone({ 'm1a-1.jsonl': journey(`M1a-${D110}: t`) });
    const p = problemsOf(long);
    assert.ok(p.includes(hidden), p.join('\n'));
    assert.ok(p.includes('m1a-1.jsonl:1: a chapter is at most 80 characters (code points), this one is 117'), p.join('\n'));
    const l = run(long);
    assert.deepEqual(leaks(l, D110.slice(0, 20)), [], l.stderr);
    // The chapter's id matches the secret value.
    const pinned = milestone({ 'm1a-1.jsonl': journey(`M1a-${PIN}: t`) });
    assert.ok(problemsOf(pinned, { secrets: new Map([['PIN', PIN]]) }).includes(hidden));
    assert.deepEqual(leaks(run(pinned, { PIN }), PIN), []);
    // The file's id matches it: the file is listed, its chapter names another.
    const named = milestone({ 'milestone.json': manifest('M1a-1', `M1a-${PIN}`), 'm1a-2.jsonl': null, [`m1a-${PIN}.jsonl`]: journey('M1a-2: t') });
    const n = checkMilestone(named, { secrets: new Map([['PIN', PIN]]) });
    assert.ok(n.problems.some((x) => x.message === hidden.slice('m1a-1.jsonl:1: '.length)), JSON.stringify(n.problems));
    assert.deepEqual(leaks(run(named, { PIN }), PIN), []);
    // A value that matches the id but not its lower-case file name.
    const upper = milestone({ 'milestone.json': manifest('M1a-1', 'M1a-2', 'M1a-2345') });
    const u = cliRun(['check-milestone', '--secret-env', 'S', upper], { env: { S: 'M1a-2345' } });
    assert.ok(u.stderr.includes('missing: milestone.json lists journeys[2]\n'), u.stderr);
    assert.ok(!u.stderr.includes('M1a-2345'), u.stderr);
    // Without a secret, the ids are printed.
    assert.deepEqual(problemsOf(milestone({ 'm1a-1.jsonl': journey('M1a-3: t') })), ["m1a-1.jsonl:1: the chapter names journey M1a-3, not this file's M1a-1"]);
  });
});

describe('printed paths are built as text (round 3, lead item 2)', () => {
  it('a `..` in the argument is printed as given, never collapsed into a secret value', () => {
    const root = join(TMP, 'dotdot-print');
    mkdirSync(join(root, 'zz9q', 'x'), { recursive: true });
    cpSync(SAMPLE_M1A, join(root, 'zz9q', 'm1a'), { recursive: true });
    writeFileSync(join(root, 'zz9q', 'm1a', 'm1a-2.jsonl'), journey('M1a-2: SAMPLE', ['output', 'Bearer abc123']));
    const r = cliRun(['check-milestone', '--secret-env', 'S', 'zz9q/x/../m1a'], { cwd: root, env: { S: 'zz9q/m1a' } });
    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes('zz9q/x/../m1a/m1a-2.jsonl:2: Bearer credential in "text"'), r.stderr);
    assert.ok(!(r.stdout + r.stderr).includes('zz9q/m1a'), r.stderr);
  });

  it('a printed path that matches a secret value across the separator shows the entry by its place', () => {
    const dir = milestone({ 'm1a-2.jsonl': journey('M1a-2: SAMPLE', ['output', 'Bearer abc123']) });
    const r = cliRun(['check-milestone', '--secret-env', 'S', dir], { env: { S: 'm1a/m1a-2.jsonl' } });
    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes(`${dir}/<entry 2>:2: Bearer credential in "text"`), r.stderr);
    assert.ok(!(r.stdout + r.stderr).includes('m1a/m1a-2.jsonl'), r.stderr);
  });
});

describe('an over-cap record keeps its place in the joined stream (round 3, lead item 3)', () => {
  it('no follow-on step or window message after it', () => {
    const [a, b] = [JWT.slice(0, 33), JWT.slice(33)];
    const dir = milestone({
      'm1a-1.jsonl': journey('M1a-1: SAMPLE first', ...Array.from({ length: 11 }, (_, i) => ['caption', `SAMPLE ${i}`])),
      // Commas: no secret rule's run continues through the big record.
      'm1a-2.jsonl': `${line(0, 'chapter', `M1a-2: SAMPLE ${a}`)}\n${outputOfBytes(1, MAX_RECORD_BYTES, ',')}\n${line(2, 'caption', b)}\n`,
    });
    for (const f of ['m1a-1.jsonl', 'm1a-2.jsonl']) assert.deepEqual(validateTranscript(readFileSync(join(dir, f))).errors, [], f);
    assert.deepEqual(problemsOf(dir), [`m1a-2.jsonl:2: record longer than ${MAX_RECORD_BYTES} bytes (in the joined milestone stream, as step 13)`]);
  });

  it('the kept record is never a valid record', () => {
    const stream = `${line(0, 'chapter', 'M1a-1: t')}\n${outputOfBytes(1, MAX_RECORD_BYTES + 1)}\n${line(2, 'caption', 'd')}\n`;
    const r = validateTranscript(Buffer.from(stream), { milestone: true, keepOverCap: true });
    assert.deepEqual(r.errors, [{ line: 2, message: `record longer than ${MAX_RECORD_BYTES} bytes` }]);
    assert.deepEqual(r.records.map((x) => x.step), [0, 2]);
  });

  it('a single file still skips an over-cap line (its text is not read)', () => {
    const big = `${line(0, 'caption', 'c')}\n${outputOfBytes(1, MAX_RECORD_BYTES + 1)}\n${line(2, 'caption', 'd')}\n`;
    assert.deepEqual(errorsOf(big), [
      { line: 2, message: `record longer than ${MAX_RECORD_BYTES} bytes` },
      { line: 3, message: '"step" must be 1 (steps count from 0 with no gap)' },
    ]);
  });
});

describe('deep nesting never stops the check (round 3, lead item 4)', () => {
  const deepLine = '['.repeat(16000);

  it('a journey line too deeply nested to locate its error is reported, and later directories are checked', () => {
    assert.equal(jsonErrorOffset(deepLine), null);
    assert.equal(jsonErrorOffset('[1,'), 3);
    const dir = milestone({ 'm1a-2.jsonl': `${readFileSync(join(SAMPLE_M1A, 'm1a-2.jsonl'), 'utf8')}${deepLine}\n` });
    const last = sampleLines('m1a-2.jsonl').length + 1;
    assert.deepEqual(problemsOf(dir), [`m1a-2.jsonl:${last}: not JSON (nested too deeply to find the error)`]);
    const r = cliRun(['check-milestone', dir, SAMPLE_M1A]);
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stdout, /2 director\(ies\), 4 journey file\(s\), \d+ valid record\(s\), 1 director\(ies\) with errors/);
  });

  it('a deeply nested field of an otherwise readable record is refused, not serialized', () => {
    const deep = `${'['.repeat(8000)}${']'.repeat(8000)}`;
    assert.deepEqual(errorsOf(`{"step":0,"type":"caption","text":"x","allow":${deep}}\n`), [{ line: 1, message: '"allow" must be one of hex-across-lines' }]);
  });

  it('a --secret-file too deeply nested to read is a usage error', () => {
    const deepFile = join(TMP, 'deep-secret.json');
    writeFileSync(deepFile, `{"seed":"abcdefghij","x":${'['.repeat(20000)}}`);
    const r = cliRun(['check', '--secret-file', deepFile, SAMPLE]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /deep-secret\.json: too deeply nested to read/);
    // Readable by scanJson, but too deep for the walk over its keys.
    const walkFile = join(TMP, 'deep-walk.json');
    const deep = `${'['.repeat(4000)}${']'.repeat(4000)}`;
    assert.doesNotThrow(() => scanJson(deep));
    writeFileSync(walkFile, `{"x":${deep},"seed":"abcdefghij"}`);
    assert.throws(() => secretsFromFile(walkFile), (e) => /deep-walk\.json: too deeply nested to read$/.test(e.message));
  });
});

describe('unlisted entries are capped (round 3, lead item 5)', () => {
  const extra = (n) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`x${String(i).padStart(2, '0')}.txt`, 'x']));

  it(`reports at most ${MAX_REPORTED_ENTRIES} entries not listed, then how many more`, () => {
    const count = (p, what) => p.filter((x) => x.endsWith(what)).length;
    const listed = ': not listed in milestone.json: a milestone directory holds only its manifest and the files of the journeys it lists';
    const exact = problemsOf(milestone(extra(MAX_REPORTED_ENTRIES)));
    assert.equal(count(exact, listed), MAX_REPORTED_ENTRIES);
    assert.equal(exact.length, MAX_REPORTED_ENTRIES);
    const dir = milestone(extra(MAX_REPORTED_ENTRIES + 5));
    const more = problemsOf(dir);
    assert.equal(count(more, listed), MAX_REPORTED_ENTRIES);
    assert.equal(more.at(-1), `${dir}: ... and 5 more entries not listed in milestone.json`);
    assert.equal(more.length, MAX_REPORTED_ENTRIES + 1);
  });

  it('the same without a manifest', () => {
    const dir = milestone({ 'milestone.json': null, ...extra(MAX_REPORTED_ENTRIES + 3) });
    const p = problemsOf(dir);
    assert.equal(p.filter((x) => x.endsWith(': neither milestone.json nor a journey file (<lower-case journey id>.jsonl)')).length, MAX_REPORTED_ENTRIES);
    assert.ok(p.includes(`${dir}: ... and 3 more entries that are neither milestone.json nor a journey file`), p.join('\n'));
  });
});

describe('the directory is looked up as given (round 3, review finding a)', () => {
  it('a `..` after a symlink is resolved by the file system, not lexically', () => {
    const root = join(TMP, 'dotdot-lookup');
    mkdirSync(join(root, 'real', 'sub'), { recursive: true });
    mkdirSync(join(root, 'a'));
    cpSync(SAMPLE_M1A, join(root, 'real', 'm1a'), { recursive: true });
    symlinkSync(join(root, 'real', 'sub'), join(root, 'a', 'link'));
    // The lexical reading, a/m1a, is a different directory, whose m1a-2
    // fails.
    cpSync(SAMPLE_M1A, join(root, 'a', 'm1a'), { recursive: true });
    writeFileSync(join(root, 'a', 'm1a', 'm1a-2.jsonl'), journey('M1a-2: SAMPLE', ['output', 'Bearer abc123']));
    const r = cliRun(['check-milestone', 'a/link/../m1a'], { cwd: root });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(cliRun(['check-milestone', 'a/m1a'], { cwd: root }).status, 1);
  });

  it('`..` names the directory by its real name', () => {
    const dir = milestone();
    mkdirSync(join(dir, 'zz'));
    const r = cliRun(['check-milestone', '..'], { cwd: join(dir, 'zz') });
    assert.equal(r.status, 1);
    // Only the nested directory: the name check passed.
    assert.equal(r.stderr, '../<entry 4>: a nested directory: a milestone directory holds only milestone.json and its journey files\n');
  });
});

// Invisible format characters and line/paragraph separators (refused in
// transcript text, escaped in printed names), as [character, U+ code].
const INVISIBLE = [0x00ad, 0x061c, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x2028, 0x2029, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff].map((cp) => [String.fromCodePoint(cp), cp.toString(16).toUpperCase().padStart(4, '0')]);

describe('invisible characters in chapter titles and printed names', () => {
  it('a chapter title holding one is refused with the control message', () => {
    for (const [ch, code] of INVISIBLE) {
      assert.deepEqual(errorsOf(journey(`M1a-1: SAMPLE ti${ch}tle`, ['caption', 'c'])), [{ line: 1, message: `control or bidirectional character U+${code} in "text"` }], code);
    }
  });

  it('check-milestone refuses one in a journey\'s chapter title, at its file and line', () => {
    const lines = sampleLines('m1a-2.jsonl');
    const chapter = JSON.parse(lines[0]);
    lines[0] = line(0, 'chapter', chapter.text.replace(' ', ' \u200b'));
    const dir = milestone({ 'm1a-2.jsonl': `${lines.join('\n')}\n` });
    assert.deepEqual(problemsOf(dir), ['m1a-2.jsonl:1: control or bidirectional character U+200B in "text"']);
  });

  it('printableName escapes each one, and leaves visible blanks (NBSP, U+3000) as they are', () => {
    for (const [ch, code] of INVISIBLE) assert.equal(printableName(`a${ch}b`), `a<U+${code}>b`, code);
    assert.equal(printableName('a\u00a0b\u3000c'), 'a\u00a0b\u3000c');
  });

  it('check prints a path holding one escaped', () => {
    const parent = join(TMP, 'zw\u200bsp\u2028x');
    mkdirSync(parent);
    const r = cliRun(['check', join(parent, 'missing.jsonl')]);
    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes(`${printableName(parent)}/missing.jsonl: cannot read: ENOENT`), r.stderr);
    assert.ok(printableName(parent).endsWith('zw<U+200B>sp<U+2028>x'));
    assert.ok(!/[\u200b\u2028]/.test(r.stdout + r.stderr), JSON.stringify(r.stderr));
  });
});

describe('printed names: astral code points and lone surrogates', () => {
  it('printableName prints an astral code point whole and a lone surrogate as its code unit', () => {
    assert.equal(printableName(`a${String.fromCodePoint(0xe0001)}b`), 'a<U+E0001>b');
    assert.equal(printableName(`a${String.fromCharCode(0xd800)}b${String.fromCharCode(0xdfff)}`), 'a<U+D800>b<U+DFFF>');
    // A pair is a visible astral character, not two surrogates.
    assert.equal(printableName(`a${String.fromCodePoint(0x1f600)}b`), `a${String.fromCodePoint(0x1f600)}b`);
  });

  it('checkMilestone names a directory holding a lone surrogate (as the API can pass it) escaped', () => {
    const bad = join(TMP, `lone${String.fromCharCode(0xd800)}`);
    assert.deepEqual(checkMilestone(bad).problems, [{ path: join(TMP, 'lone<U+D800>'), line: null, message: 'cannot read: ENOENT' }]);
  });

  it('a lone surrogate cannot reach the CLI: the argument arrives as U+FFFD, which is visible and printed as is', () => {
    const r = cliRun(['check', join(TMP, `nope${String.fromCharCode(0xd800)}x.jsonl`)]);
    assert.equal(r.status, 1);
    assert.equal(r.stderr, `${join(TMP, `nope${String.fromCodePoint(0xfffd)}x.jsonl`)}: cannot read: ENOENT\n`);
  });
});

describe('secret labels never print a configured value (round 4, P1)', () => {
  const SEED = 'seed-value-0001';
  const SECRET = 'hunter2-not-real-77';
  // A --secret-file in a fresh directory, named `name`, holding `json`.
  const keyFile = (name, json) => {
    const dir = mkdtempSync(join(TMP, 'label-'));
    const file = join(dir, name);
    writeFileSync(file, JSON.stringify(json));
    return file;
  };
  const leaked = (r, ...values) => values.filter((v) => (r.stdout + r.stderr).includes(v));

  it('a --secret-file name that holds a --secret-env value is shown by its place, <secret N>', () => {
    const file = keyFile(`${SECRET}.json`, { seed: SEED });
    const t = join(dirname(file), 't.jsonl');
    writeFileSync(t, transcript(['output', `x ${SEED}`], ['output', SEED.slice(0, 7)], ['output', SEED.slice(7)]));
    const r = cliRun(['check', '--secret-env', 'S', '--secret-file', file, t], { env: { S: SECRET } });
    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes(`${t}:1: the value of <secret 2> appears in the record\n`), r.stderr);
    assert.ok(r.stderr.includes(`${t}:3: the value of <secret 2> across the records on lines 2-3 (texts joined)\n`), r.stderr);
    assert.deepEqual(leaked(r, SECRET), [], r.stderr);
  });

  it('a JSON key path that holds a --secret-env value is shown by its place', () => {
    const PLAIN = 'hunter2_not_real_77';
    const file = keyFile('keys.json', { [PLAIN]: { seed: SEED } });
    const t = join(dirname(file), 't.jsonl');
    writeFileSync(t, transcript(['output', `x ${SEED}`]));
    const r = cliRun(['check', '--secret-env', 'S', '--secret-file', file, t], { env: { S: PLAIN } });
    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes(`${t}:1: the value of <secret 2> appears in the record\n`), r.stderr);
    assert.deepEqual(leaked(r, PLAIN), [], r.stderr);
  });

  it('a label that holds its own value, a --secret-env name that is another value, and a label of a secret rule\'s shape', () => {
    const own = keyFile(`${SEED}.json`, { seed: SEED });
    assert.deepEqual(errorsOf(transcript(['output', SEED]), { secrets: secretsFromFile(own) }), [{ line: 1, message: 'the value of <secret 1> appears in the record' }]);
    const env = new Map([['ABCDEFGHIJ', 'zzzzzzzz-value-1'], ['OTHER', 'ABCDEFGHIJ']]);
    assert.deepEqual(errorsOf(transcript(['output', 'zzzzzzzz-value-1']), { secrets: env }), [{ line: 1, message: 'the value of <secret 1> appears in the record' }]);
    const shaped = keyFile(`${JWT}.json`, { seed: SEED });
    assert.deepEqual(errorsOf(transcript(['output', SEED]), { secrets: secretsFromFile(shaped) }), [{ line: 1, message: 'the value of <secret 1> appears in the record' }]);
    // A label that matches nothing is printed as before.
    assert.deepEqual(errorsOf(transcript(['output', SEED]), { secrets: secretsFromFile(keyFile('plain.json', { seed: SEED })) }), [{ line: 1, message: 'the value of plain.json seed appears in the record' }]);
  });

  it('in check-milestone: a chapter title and a window across a journey boundary name the value by its place', () => {
    const file = keyFile(`${SECRET}.json`, { seed: SEED });
    const dir = milestone({ 'm1a-1.jsonl': journey('M1a-1: SAMPLE', ['output', SEED.slice(0, 7)]), 'm1a-2.jsonl': journey(`M1a-2: SAMPLE ${SEED}`, ['output', SEED.slice(7)]) });
    const r = cliRun(['check-milestone', '--secret-env', 'S', '--secret-file', file, dir], { env: { S: SECRET } });
    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes(`${dir}/m1a-2.jsonl:1: the value of <secret 2> appears in the record\n`), r.stderr);
    assert.ok(r.stderr.includes(`${dir}/m1a-2.jsonl:2: the value of <secret 2> across the records on m1a-1.jsonl:2 - m1a-2.jsonl:2 (chapters removed)\n`), r.stderr);
    assert.deepEqual(leaked(r, SECRET), [], r.stderr);
  });
});

describe('checkMilestone names its directory as the CLI does (round 4, P1)', () => {
  const SECRET = 'dir-secret-424242';

  it('by default: a directory that matches a secret value is <argument 1>, in problems and notes', () => {
    const secrets = new Map([['S', SECRET]]);
    const missing = checkMilestone(join(TMP, `missing-${SECRET}`), { secrets });
    assert.deepEqual(missing.problems, [{ path: '<argument 1>', line: null, message: 'cannot read: ENOENT' }]);
    const root = join(TMP, `root-${SECRET}`);
    mkdirSync(root);
    cpSync(SAMPLE_M1A, join(root, 'm1a'), { recursive: true });
    writeFileSync(join(root, 'm1a', 'milestone.json'), '{}');
    writeFileSync(join(root, 'm1a', 'm1a-2.jsonl'), journey('M1a-2: SAMPLE', ['output', 'Bearer abc123']));
    const r = checkMilestone(join(root, 'm1a'), { secrets });
    assert.deepEqual(r.notes, ['<argument 1>: the joined checks were not run: the manifest is missing or bad']);
    assert.ok(r.problems.some((p) => p.path === '<argument 1>/m1a-2.jsonl' && p.line === 2), JSON.stringify(r.problems));
    assert.ok(!JSON.stringify(r).includes(SECRET), JSON.stringify(r));
    // `argument` is its 0-based place among the CLI's paths.
    assert.equal(checkMilestone(join(TMP, `missing-${SECRET}`), { secrets, argument: 2 }).problems[0].path, '<argument 3>');
  });

  it('the CLI and the API share one formatter, argumentLabel', () => {
    const secrets = new Map([['S', SECRET]]);
    assert.equal(argumentLabel(`x/${SECRET}`, 1, secrets), '<argument 2>');
    assert.equal(argumentLabel(`x/${JWT}`, 0), '<argument 1>');
    assert.equal(argumentLabel(`x${ESC}y`, 0, secrets), 'x<U+001B>y');
    // Without a secret: printableName, as before.
    assert.deepEqual(checkMilestone(join(TMP, `missing${ESC}`)).problems[0].path, printableName(join(TMP, `missing${ESC}`)));
  });
});

describe('the directory name follows the OS through a link (round 4, P2)', () => {
  it('`a/link/..` where link points into m1a: the name is m1a, as realpath(3) resolves it', () => {
    const root = join(TMP, 'dotdot-native');
    mkdirSync(join(root, 'real'), { recursive: true });
    mkdirSync(join(root, 'a'));
    cpSync(SAMPLE_M1A, join(root, 'real', 'm1a'), { recursive: true });
    mkdirSync(join(root, 'real', 'm1a', 'zz'));
    symlinkSync(join(root, 'real', 'm1a', 'zz'), join(root, 'a', 'link'));
    const r = cliRun(['check-milestone', 'a/link/..'], { cwd: root });
    assert.equal(r.status, 1);
    // Only the nested directory: the name check passed (the lexical
    // reading, `a`, would fail it).
    assert.equal(r.stderr, 'a/link/../<entry 4>: a nested directory: a milestone directory holds only milestone.json and its journey files\n');
    // The API, with an absolute path built as text (path.join would
    // collapse the `..` itself).
    assert.deepEqual(problemsOf(`${root}/a/link/..`), ['<entry 4>: a nested directory: a milestone directory holds only milestone.json and its journey files']);
  });
});

describe('the manifest is read up to its cap only (round 4, P3a)', () => {
  // Runs `body` with node:fs readSync and readFileSync wrapped to count
  // the bytes they return (transcript.mjs's named imports of node:fs
  // follow syncBuiltinESMExports); returns the count. A readSync made by
  // readFileSync itself is not counted twice.
  const countingReads = (body) => {
    const { readSync, readFileSync: readWhole } = fs;
    let read = 0;
    let inWhole = false;
    fs.readSync = (...args) => {
      const got = readSync(...args);
      if (!inWhole) read += got;
      return got;
    };
    fs.readFileSync = (...args) => {
      inWhole = true;
      try {
        const got = readWhole(...args);
        read += got.length;
        return got;
      } finally {
        inWhole = false;
      }
    };
    syncBuiltinESMExports();
    try {
      body();
    } finally {
      fs.readSync = readSync;
      fs.readFileSync = readWhole;
      syncBuiltinESMExports();
    }
    return read;
  };

  it('a manifest that grows after the size check is refused as too large, without reading it whole', () => {
    const dir = mkdtempSync(join(TMP, 'grow-'));
    const file = join(dir, 'milestone.json');
    writeFileSync(file, '{}');
    // 32 MiB past the cap after the fstat (sparse). A reverted bound is
    // seen in the bytes read, counted below, not by letting it read or
    // allocate gigabytes: readFileSync(fd) would read all 32 MiB.
    const GROWN = MAX_MANIFEST_BYTES + 32 * 2 ** 20;
    const read = countingReads(() =>
      assert.throws(() => readNoFollow(file, MAX_MANIFEST_BYTES, { beforeRead: () => truncateSync(file, GROWN) }), (e) => e.code === 'too large'),
    );
    assert.ok(read > 0 && read <= MAX_MANIFEST_BYTES + 1, `read ${read} bytes of a ${GROWN}-byte file`);
    // One byte over the cap after the fstat.
    writeFileSync(file, '{}');
    assert.throws(() => readNoFollow(file, 10, { beforeRead: () => writeFileSync(file, 'x'.repeat(11)) }), (e) => e.code === 'too large');
    writeFileSync(file, '{}');
    assert.equal(readNoFollow(file, 10, { beforeRead: () => writeFileSync(file, 'x'.repeat(10)) }).toString(), 'x'.repeat(10));
  });
});

describe('symlinks and nested directories count toward the entry cap (round 4, P3a)', () => {
  const NESTED = ': a nested directory: a milestone directory holds only milestone.json and its journey files';
  const SYM = ': a symlink: a milestone directory holds only regular files, and symlinks are not followed';
  const UNLISTED = ': not listed in milestone.json: a milestone directory holds only its manifest and the files of the journeys it lists';

  it(`reports at most ${MAX_REPORTED_ENTRIES} nested directories, then how many more`, () => {
    const dir = milestone();
    for (let i = 0; i < MAX_REPORTED_ENTRIES + 5; i++) mkdirSync(join(dir, `d${String(i).padStart(2, '0')}`));
    const p = problemsOf(dir);
    assert.equal(p.filter((x) => x.endsWith(NESTED)).length, MAX_REPORTED_ENTRIES);
    assert.equal(p.at(-1), `${dir}: ... and 5 more entries that cannot be read, are symlinks, nested directories or not regular files, or are not allowed in a milestone directory`);
    assert.equal(p.length, MAX_REPORTED_ENTRIES + 1);
  });

  it('symlinks and unlisted files share one budget; the count names unlisted entries when only they are left out', () => {
    const dir = milestone();
    for (let i = 0; i < 15; i++) symlinkSync(join(SAMPLE_M1A, 'm1a-1.jsonl'), join(dir, `l${String(i).padStart(2, '0')}`));
    for (let i = 0; i < 10; i++) writeFileSync(join(dir, `x${String(i).padStart(2, '0')}.txt`), 'x');
    const p = problemsOf(dir);
    assert.equal(p.filter((x) => x.endsWith(SYM)).length, 15);
    assert.equal(p.filter((x) => x.endsWith(UNLISTED)).length, 5);
    assert.equal(p.at(-1), `${dir}: ... and 5 more entries not listed in milestone.json`);
    assert.equal(p.length, MAX_REPORTED_ENTRIES + 1);
    // More symlinks than the cap, and unlisted files: the generic count.
    const many = milestone();
    for (let i = 0; i < MAX_REPORTED_ENTRIES + 2; i++) symlinkSync(join(SAMPLE_M1A, 'm1a-1.jsonl'), join(many, `l${String(i).padStart(2, '0')}`));
    for (let i = 0; i < 3; i++) writeFileSync(join(many, `x${i}.txt`), 'x');
    const q = problemsOf(many);
    assert.equal(q.filter((x) => x.endsWith(SYM)).length, MAX_REPORTED_ENTRIES);
    assert.equal(q.filter((x) => x.endsWith(UNLISTED)).length, 0);
    assert.equal(q.at(-1), `${many}: ... and 5 more entries that cannot be read, are symlinks, nested directories or not regular files, or are not allowed in a milestone directory`);
  });
});

describe('two --secret-env names that print the same keep both values (round 4b, item 1)', () => {
  // `A` + ESC prints as A<U+001B>, the same as the literal name `A<U+001B>`.
  const NAMES = [`A${ESC}`, 'A<U+001B>'];
  const ENV = { [NAMES[0]]: 'first-env-value-1', [NAMES[1]]: 'second-env-value-2' };

  it('secretsFromEnv keeps both, the later under `#2`', () => {
    const secrets = secretsFromEnv(NAMES, ENV);
    assert.deepEqual([...secrets], [['A<U+001B>', 'first-env-value-1'], ['A<U+001B> #2', 'second-env-value-2']]);
    // The same name twice is one secret.
    assert.equal(secretsFromEnv([NAMES[0], NAMES[0]], ENV).size, 1);
  });

  it('both values stay protected, through the CLI', () => {
    const dir = mkdtempSync(join(TMP, 'env-collide-'));
    for (const [i, v] of Object.values(ENV).entries()) {
      const t = join(dir, `t${i}.jsonl`);
      writeFileSync(t, transcript(['output', `x ${v}`]));
      const err = [];
      assert.equal(main(['check', '--secret-env', NAMES[0], '--secret-env', NAMES[1], t], { env: ENV, out: () => {}, error: (s) => err.push(s) }), 1, v);
      assert.ok(err.some((e) => e.includes('appears in the record')), `${v}: ${err}`);
    }
  });
});

describe('configuration errors never print a configured value (round 4b, item 2)', () => {
  const SECRET = 'hunter2-not-real-77';
  const usage = (args, env) => {
    const err = [];
    const status = main(args, { env, out: () => {}, error: (s) => err.push(s) });
    return { status, stderr: err.join('\n') };
  };
  const dirOf = () => mkdtempSync(join(TMP, 'cfg-'));

  it('a --secret-file path that holds a --secret-env value is `--secret-file #N`, for every error', () => {
    const dir = dirOf();
    const named = (body) => {
      const f = join(dir, `${SECRET}-${Math.random().toString(36).slice(2)}.json`);
      if (body !== null) writeFileSync(f, body);
      return f;
    };
    const cases = [
      [null, 'cannot read: ENOENT'],
      ['{"seed": x}', 'not JSON at character 10'],
      [`{"x":${'['.repeat(20000)}}`, 'too deeply nested to read'],
      ['{"other":"abcdefghij"}', 'no string under a key named seed, private_key, secret, password'],
      ['{"seed":"short"}', 'seed is shorter than 8 characters'],
    ];
    for (const [body, message] of cases) {
      const r = usage(['check', '--secret-env', 'S', '--secret-file', join(HERE, '..', '..', 'tests', 'conformance', 'fixtures', '_recovery', 'recovery.test-key.json'), '--secret-file', named(body), SAMPLE], { S: SECRET });
      assert.equal(r.status, 2, r.stderr);
      assert.ok(r.stderr.startsWith(`transcript: --secret-file #2: ${message}\n`), r.stderr);
      assert.ok(!r.stderr.includes(SECRET), r.stderr);
    }
    // A path that matches nothing keeps its readable name.
    const plain = join(dir, 'plain-missing.json');
    assert.ok(usage(['check', '--secret-file', plain, SAMPLE], {}).stderr.startsWith(`transcript: --secret-file ${plain}: cannot read: ENOENT\n`));
  });

  it('a path that holds the value of an earlier --secret-file, or of its own file, is `#N` too', () => {
    const dir = dirOf();
    const first = join(dir, 'first.json');
    writeFileSync(first, JSON.stringify({ seed: 'earlier-seed-1234' }));
    const r = usage(['check', '--secret-file', first, '--secret-file', join(dir, 'earlier-seed-1234.json'), SAMPLE], {});
    assert.ok(r.stderr.startsWith('transcript: --secret-file #2: cannot read: ENOENT\n'), r.stderr);
    assert.ok(!r.stderr.includes('earlier-seed-1234'), r.stderr);
    const own = join(dir, 'own-seed-value-77.json');
    writeFileSync(own, JSON.stringify({ seed: 'own-seed-value-77', more: { password: 'short' } }));
    const o = usage(['check', '--secret-file', own, SAMPLE], {});
    assert.ok(o.stderr.startsWith('transcript: --secret-file #1: more.password is shorter than 8 characters\n'), o.stderr);
    assert.ok(!o.stderr.includes('own-seed-value-77'), o.stderr);
  });

  it('a key path that holds a configured value is `field #N`', () => {
    const PLAIN = 'hunter2_not_real_77';
    const dir = dirOf();
    const file = join(dir, 'keys.json');
    writeFileSync(file, JSON.stringify({ a: { seed: 'long-enough-1' }, [PLAIN]: { seed: 'short' } }));
    const r = usage(['check', '--secret-env', 'S', '--secret-file', file, SAMPLE], { S: PLAIN });
    assert.ok(r.stderr.startsWith(`transcript: --secret-file ${file}: field #2 is shorter than 8 characters\n`), r.stderr);
    assert.ok(!r.stderr.includes(PLAIN), r.stderr);
    // The same field, without the env value: its key path.
    assert.ok(usage(['check', '--secret-file', file, SAMPLE], {}).stderr.startsWith(`transcript: --secret-file ${file}: ${PLAIN}.seed is shorter than 8 characters\n`));
    // secretsFromFile called directly takes the values already configured.
    assert.throws(() => secretsFromFile(file, { known: new Map([['S', PLAIN]]), index: 4 }), (e) => e.message === `--secret-file ${file}: field #2 is shorter than 8 characters`);
  });

  it('a --secret-env name that holds an earlier --secret-env value is `--secret-env #N`', () => {
    const r = usage(['check', '--secret-env', 'A', '--secret-env', 'ABCDEFGHIJKL', SAMPLE], { A: 'ABCDEFGHIJKL' });
    assert.equal(r.status, 2);
    assert.ok(r.stderr.startsWith('transcript: --secret-env #2: the variable is unset or empty\n'), r.stderr);
    assert.ok(!r.stderr.includes('ABCDEFGHIJKL'), r.stderr);
    const s = usage(['check', '--secret-env', 'A', '--secret-env', 'ABCDEFGHIJKL', SAMPLE], { A: 'ABCDEFGHIJKL', ABCDEFGHIJKL: 'short' });
    assert.ok(s.stderr.startsWith(`transcript: --secret-env #2: the value is shorter than 8 characters and would match ordinary text\n`), s.stderr);
  });
});

describe('unreadable journey files count toward a cap (round 4b, item 3; round 4c, item 2)', () => {
  const READ = ': cannot read: ELOOP';
  const GENERIC = 'more entries that cannot be read, are symlinks, nested directories or not regular files, or are not allowed in a milestone directory';
  const ids = (from, to) => Array.from({ length: to - from + 1 }, (_, i) => `M1a-${from + i}`);
  // Turns the files of `list` into symlinks: given as `beforeReads`, after
  // the entry scan, so lstat saw regular files and the read fails.
  const swapper = (dir, list) => () => {
    for (const id of list) {
      const f = join(dir, `${id.toLowerCase()}.jsonl`);
      unlinkSync(f);
      symlinkSync(join(SAMPLE_M1A, 'm1a-1.jsonl'), f);
    }
  };
  const journeys = (list) => Object.fromEntries(list.map((id) => [`${id.toLowerCase()}.jsonl`, journey(`${id}: SAMPLE`, ['caption', 'SAMPLE'])]));

  it(`listed journey files that cannot be read: at most ${MAX_REPORTED_ENTRIES} named, then how many more, after the reads`, () => {
    const list = ids(1, 25);
    const dir = milestone({ 'milestone.json': JSON.stringify({ milestone: 'M1a', journeys: list }), ...journeys(list) });
    const p = problemsOf(dir, { beforeReads: swapper(dir, list) });
    assert.equal(p.filter((x) => x.endsWith(READ)).length, MAX_REPORTED_ENTRIES);
    assert.equal(p.at(-1), `${dir}: ... and 5 more listed journey files that are not regular files or cannot be read`);
    assert.equal(p.length, MAX_REPORTED_ENTRIES + 1);
  });

  it('other journey files that cannot be read share the entry budget with nested directories', () => {
    // No manifest: every journey file name is read alone, none is listed.
    const list = ids(3, 12);
    const dir = milestone({ 'milestone.json': null, ...journeys(list) });
    for (let i = 0; i < 15; i++) mkdirSync(join(dir, `d${String(i).padStart(2, '0')}`));
    const p = problemsOf(dir, { beforeReads: swapper(dir, list) });
    assert.equal(p.filter((x) => x.endsWith(': a nested directory: a milestone directory holds only milestone.json and its journey files')).length, 15);
    assert.equal(p.filter((x) => x.endsWith(READ)).length, 5);
    assert.equal(p.at(-1), `${dir}: ... and 5 ${GENERIC}`);
  });
});

describe('a printable label is compared with the values as printed too (round 4c, item 1)', () => {
  const SEED = 'seed-value-0004';
  const run = (args, env) => {
    const err = [];
    const status = main(args, { env, out: () => {}, error: (s) => err.push(s) });
    return { status, stderr: err.join('\n') };
  };

  it('a --secret-file base name holding a value with a TAB is <secret N>', () => {
    const VALUE = 'tab\tsecret-77';
    const dir = mkdtempSync(join(TMP, 'tab-'));
    const file = join(dir, `${VALUE}.json`);
    writeFileSync(file, JSON.stringify({ seed: SEED }));
    const t = join(dir, 't.jsonl');
    writeFileSync(t, transcript(['output', `x ${SEED}`]));
    const r = run(['check', '--secret-env', 'S', '--secret-file', file, t], { S: VALUE });
    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes(`${t}:1: the value of <secret 2> appears in the record`), r.stderr);
    assert.ok(!r.stderr.includes(printableName(VALUE)) && !r.stderr.includes(VALUE), r.stderr);
  });

  it('a --secret-env name holding a value with an ESC is <secret N>', () => {
    const NAME = `esc${ESC}name-value`;
    const dir = mkdtempSync(join(TMP, 'esc-'));
    const t = join(dir, 't.jsonl');
    writeFileSync(t, transcript(['output', 'x zzzzzzzz-value-1']));
    const r = run(['check', '--secret-env', 'OTHER', '--secret-env', NAME, t], { OTHER: NAME, [NAME]: 'zzzzzzzz-value-1' });
    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes(`${t}:1: the value of <secret 2> appears in the record`), r.stderr);
    assert.ok(!r.stderr.includes(printableName(NAME)), r.stderr);
  });

  it('a path or name whose printed form holds a value is shown by its place (argument, --secret-file, --secret-env)', () => {
    const LITERAL = '<U+0009>abcdefgh';
    const secrets = new Map([['S', LITERAL]]);
    // Raw, the path holds a TAB; printed, it holds the value.
    assert.equal(argumentLabel('x\tabcdefgh', 0, secrets), '<argument 1>');
    const missing = run(['check', '--secret-env', 'S', '--secret-file', join(TMP, 'x\tabcdefgh.json'), SAMPLE], { S: LITERAL });
    assert.ok(missing.stderr.startsWith('transcript: --secret-file #1: cannot read: ENOENT\n'), missing.stderr);
    const env = run(['check', '--secret-env', 'S', '--secret-env', 'y\tabcdefgh', SAMPLE], { S: LITERAL });
    assert.ok(env.stderr.startsWith('transcript: --secret-env #2: the variable is unset or empty\n'), env.stderr);
    for (const r of [missing, env]) assert.ok(!r.stderr.includes(LITERAL), r.stderr);
  });
});

describe('the manifest and the listed journey files are always named (round 4c, item 2)', () => {
  const SYM = ': a symlink: a milestone directory holds only regular files, and symlinks are not followed';
  // `n` nested directories named a00, a01, ...: they sort before every
  // journey file and milestone.json.
  const early = (dir, n) => {
    for (let i = 0; i < n; i++) mkdirSync(join(dir, `a${String(i).padStart(2, '0')}`));
  };

  it('a symlinked milestone.json after 25 bad entries', () => {
    const dir = milestone();
    early(dir, 25);
    unlinkSync(join(dir, 'milestone.json'));
    symlinkSync(join(SAMPLE_M1A, 'milestone.json'), join(dir, 'milestone.json'));
    const p = problemsOf(dir);
    assert.ok(p.includes(`milestone.json${SYM}`), p.join('\n'));
  });

  it('a symlinked listed journey file after 25 bad entries', () => {
    const dir = milestone();
    early(dir, 25);
    unlinkSync(join(dir, 'm1a-2.jsonl'));
    symlinkSync(join(SAMPLE_M1A, 'm1a-2.jsonl'), join(dir, 'm1a-2.jsonl'));
    const p = problemsOf(dir);
    assert.ok(p.includes(`m1a-2.jsonl${SYM}`), p.join('\n'));
    assert.equal(p.filter((x) => x.endsWith(': a nested directory: a milestone directory holds only milestone.json and its journey files')).length, MAX_REPORTED_ENTRIES);
  });

  it(`listed journey files have their own cap of ${MAX_REPORTED_ENTRIES}, and leave the entry budget to the others`, () => {
    const list = Array.from({ length: 25 }, (_, i) => `M1a-${i + 1}`);
    const dir = milestone({ 'milestone.json': JSON.stringify({ milestone: 'M1a', journeys: list }) });
    for (const id of list) {
      rmSync(join(dir, `${id.toLowerCase()}.jsonl`), { force: true });
      symlinkSync(join(SAMPLE_M1A, 'm1a-1.jsonl'), join(dir, `${id.toLowerCase()}.jsonl`));
    }
    for (let i = 0; i < 3; i++) writeFileSync(join(dir, `x${i}.txt`), 'x');
    const p = problemsOf(dir);
    assert.equal(p.filter((x) => x.endsWith(SYM)).length, MAX_REPORTED_ENTRIES);
    assert.equal(p.filter((x) => x.endsWith(': not listed in milestone.json: a milestone directory holds only its manifest and the files of the journeys it lists')).length, 3);
    assert.equal(p.at(-1), `${dir}: ... and 5 more listed journey files that are not regular files or cannot be read`);
  });
});

describe('what the entry cap covers, and what it does not (round 4c, item 3)', () => {
  it('an unlisted .jsonl file counts once toward the cap, but is still checked alone, and its errors are all reported', () => {
    const extra = Object.fromEntries(Array.from({ length: 25 }, (_, i) => [`x${String(i).padStart(2, '0')}.jsonl`, transcript(['caption', 'x'])]));
    const dir = milestone(extra);
    const r = checkMilestone(dir);
    const p = problemsOf(dir);
    // 20 "not listed" messages, then the count.
    assert.equal(p.filter((x) => /^<entry \d+>: not listed in milestone\.json/.test(x)).length, MAX_REPORTED_ENTRIES);
    assert.equal(p.at(-1), `${dir}: ... and 5 more entries not listed in milestone.json`);
    // Each of the 25 is still read and checked alone: its errors are not
    // in the cap.
    assert.equal(p.filter((x) => /^<entry \d+>:1: a journey file of a milestone opens with its chapter, at step 0$/.test(x)).length, 25);
    assert.equal(r.files, 27);
  });

  it('an unlisted .jsonl file that lstat saw as regular but cannot be read takes two places: not listed, and not readable', () => {
    const dir = milestone({ 'x.jsonl': transcript(['caption', 'x']) });
    const swap = () => {
      unlinkSync(join(dir, 'x.jsonl'));
      symlinkSync(join(SAMPLE_M1A, 'm1a-1.jsonl'), join(dir, 'x.jsonl'));
    };
    assert.deepEqual(problemsOf(dir, { beforeReads: swap }), [
      '<entry 4>: not listed in milestone.json: a milestone directory holds only its manifest and the files of the journeys it lists',
      '<entry 4>: cannot read: ELOOP',
    ]);
  });
});

describe('every kind of bad entry shares the budget (round 4c, item 5)', () => {
  const GENERIC = 'more entries that cannot be read, are symlinks, nested directories or not regular files, or are not allowed in a milestone directory';
  const fifoProbe = join(TMP, 'fifo-probe');
  const canFifo = spawnSync('mkfifo', [fifoProbe]).status === 0;

  it(`FIFOs: at most ${MAX_REPORTED_ENTRIES} "not a regular file", then how many more`, { skip: canFifo ? false : 'mkfifo is unavailable here' }, () => {
    const dir = milestone();
    for (let i = 0; i < 20; i++) assert.equal(spawnSync('mkfifo', [join(dir, `f${String(i).padStart(2, '0')}`)]).status, 0);
    for (let i = 0; i < 5; i++) mkdirSync(join(dir, `n${i}`));
    const p = problemsOf(dir);
    assert.equal(p.filter((x) => x.endsWith(': not a regular file')).length, MAX_REPORTED_ENTRIES);
    assert.equal(p.at(-1), `${dir}: ... and 5 ${GENERIC}`);
  });

  it('entries that cannot be lstat-ed (removed after the listing)', () => {
    const dir = milestone();
    const gone = Array.from({ length: 25 }, (_, i) => `x${String(i).padStart(2, '0')}.txt`);
    for (const n of gone) writeFileSync(join(dir, n), 'x');
    const p = problemsOf(dir, { afterList: () => gone.forEach((n) => unlinkSync(join(dir, n))) });
    assert.equal(p.filter((x) => x.endsWith(': cannot read: ENOENT')).length, MAX_REPORTED_ENTRIES);
    assert.equal(p.at(-1), `${dir}: ... and 5 ${GENERIC}`);
    assert.equal(p.length, MAX_REPORTED_ENTRIES + 1);
  });
});

describe('a --secret-env error never prints a value configured after it (follow-up to #225)', () => {
  const usage = (args, env) => {
    const err = [];
    const status = main(args, { env, out: () => {}, error: (s) => err.push(s) });
    return { status, stderr: err.join('\n') };
  };
  const LATER = 'later-value-not-real-77';

  it('every --secret-env value is read before an error names a variable', () => {
    // The first name holds the second variable's value.
    const r = usage(['check', '--secret-env', LATER, '--secret-env', 'B', SAMPLE], { B: LATER });
    assert.equal(r.status, 2, r.stderr);
    assert.ok(r.stderr.startsWith('transcript: --secret-env #1: the variable is unset or empty\n'), r.stderr);
    assert.ok(!r.stderr.includes(LATER), r.stderr);
    const s = usage(['check', '--secret-env', LATER, '--secret-env', 'B', SAMPLE], { B: LATER, [LATER]: 'short' });
    assert.ok(s.stderr.startsWith('transcript: --secret-env #1: the value is shorter than 8 characters and would match ordinary text\n'), s.stderr);
    assert.ok(!s.stderr.includes(LATER), s.stderr);
    // secretsFromEnv alone reads every value first too.
    assert.throws(() => secretsFromEnv([LATER, 'B'], { B: LATER }), (e) => e.message === '--secret-env #1: the variable is unset or empty');
  });

  it('the --secret-file values are loaded before a --secret-env error is raised', () => {
    const dir = mkdtempSync(join(TMP, 'env-later-'));
    const file = join(dir, 'k.json');
    writeFileSync(file, JSON.stringify({ seed: LATER }));
    const r = usage(['check', '--secret-env', LATER, '--secret-file', file, SAMPLE], {});
    assert.equal(r.status, 2, r.stderr);
    assert.ok(r.stderr.startsWith('transcript: --secret-env #1: the variable is unset or empty\n'), r.stderr);
    assert.ok(!r.stderr.includes(LATER), r.stderr);
    // A name that matches nothing keeps its readable name.
    assert.ok(usage(['check', '--secret-env', 'PLAIN_NAME', '--secret-file', file, SAMPLE], {}).stderr.startsWith('transcript: --secret-env PLAIN_NAME: the variable is unset or empty\n'));
    // A --secret-file error is raised as the files load, before the
    // deferred --secret-env error.
    const f = usage(['check', '--secret-env', 'PLAIN_NAME', '--secret-file', join(dir, 'missing.json'), SAMPLE], {});
    assert.ok(f.stderr.startsWith(`transcript: --secret-file ${join(dir, 'missing.json')}: cannot read: ENOENT\n`), f.stderr);
  });
});
