// Pure tests of render.mjs (no browser, no ffmpeg):
//   node --test scripts/demo/render.test.mjs
//
// The transcript is read once: validation, captions, the published copy and
// its checksum come from that snapshot, never from the input path again.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { LEAD_IN_FILTER, LEAD_IN_LATE_SLACK_MS, RECORDING_FRAME_MS, RenderError, detectLeadIn, keepRawRecording, leadInLine, outputName, parseBlackIntervals, publishFiles, refuseChapters, render } from './render.mjs';
import * as R from './render.mjs';
import { recordsFromBytes } from './transcript.mjs';
import { toVtt } from './vtt.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const SAMPLE = join(HERE, 'sample', 'sample.transcript.jsonl');
const TMP = mkdtempSync(join(tmpdir(), 'demo-render-test-'));
after(() => rmSync(TMP, { recursive: true, force: true }));
const sha256 = (b) => createHash('sha256').update(b).digest('hex');

describe('the transcript snapshot', () => {
  it('publishes the snapshot, even when the input file has changed since it was read', () => {
    const input = join(TMP, 'snap.transcript.jsonl');
    writeFileSync(input, readFileSync(SAMPLE));
    const bytes = readFileSync(input);
    const records = recordsFromBytes(bytes, input);
    // The file changes after the read (here to a transcript that would fail).
    writeFileSync(input, '{"step":0,"type":"output","text":"Bearer abc123"}\n');
    const out = mkdtempSync(join(TMP, 'out-'));
    writeFileSync(join(out, 'snap.mp4'), 'not a video');
    const files = publishFiles({ outDir: out, name: outputName(input), bytes, records });
    assert.deepEqual(readFileSync(files.transcript), bytes);
    assert.equal(readFileSync(files.vtt, 'utf8'), toVtt(records));
    const sums = Object.fromEntries(
      readFileSync(files.sums, 'utf8')
        .trimEnd()
        .split('\n')
        .map((l) => l.split('  ').reverse()),
    );
    assert.deepEqual(Object.keys(sums).sort(), ['snap.mp4', 'snap.transcript.jsonl', 'snap.vtt']);
    assert.equal(sums['snap.transcript.jsonl'], sha256(bytes));
    assert.equal(sums['snap.vtt'], sha256(readFileSync(files.vtt)));
  });

  it('render() reads the input path once and never copies or re-reads it', () => {
    const source = readFileSync(join(HERE, 'render.mjs'), 'utf8');
    const body = source.slice(source.indexOf('export async function render('), source.indexOf('const USAGE'));
    // The one read is readSnapshot(), whose body is a single readFileSync
    // of its path; render() calls it once and reads nothing else.
    const snapshot = source.slice(source.indexOf('export function readSnapshot('), source.indexOf('export async function render('));
    assert.equal(snapshot.match(/readFileSync\(/g)?.length, 1, 'one read in readSnapshot()');
    assert.match(snapshot, /return readFileSync\(path\);/);
    assert.equal(body.match(/readFileSync\(/g), null, 'no direct read in render()');
    assert.equal(body.match(/readSnapshot\(/g)?.length, 1, 'one read in render()');
    assert.match(body, /const bytes = readSnapshot\(transcriptPath, label\);/);
    assert.match(body, /recordsFromBytes\(bytes, label/);
    assert.match(body, /publishFiles\(\{ outDir, name, bytes, records \}\)/);
    assert.doesNotMatch(source, /copyFileSync|readTranscript\(|createReadStream/);
  });

  it('names the outputs after the transcript', () => {
    assert.equal(outputName('/x/m1a.transcript.jsonl'), 'm1a');
    assert.equal(outputName('m1a.jsonl'), 'm1a');
  });
});

describe('DEMO_KEEP_RAW', () => {
  const raw = join(TMP, 'raw');
  mkdirSync(raw, { recursive: true });
  writeFileSync(join(raw, 'page.webm'), 'raw recording');

  it('copies the raw recording directory and says where', () => {
    const dest = join(TMP, 'kept', 'here');
    assert.equal(keepRawRecording(raw, dest), `kept the raw recording in ${dest}`);
    assert.equal(readFileSync(join(dest, 'page.webm'), 'utf8'), 'raw recording');
  });

  it('never throws: a copy that fails is a line, not an exception', () => {
    const file = join(TMP, 'a-file');
    writeFileSync(file, 'x');
    const dest = join(file, 'below');
    let note;
    assert.doesNotThrow(() => {
      note = keepRawRecording(raw, dest);
    });
    assert.equal(note, `DEMO_KEEP_RAW: could not keep the raw recording in ${dest} (ENOTDIR)`);
    assert.equal(existsSync(dest), false);
  });

  it('keeps nothing, and creates nothing, when no recording was written', () => {
    const empty = join(TMP, 'raw-empty');
    mkdirSync(empty);
    const dest = join(TMP, 'kept-nothing');
    assert.equal(keepRawRecording(empty, dest), 'DEMO_KEEP_RAW: no raw recording was written, nothing kept');
    assert.equal(keepRawRecording(join(TMP, 'raw-missing'), dest), 'DEMO_KEEP_RAW: no raw recording was written, nothing kept');
    assert.equal(existsSync(dest), false);
  });

  it('a raw directory that cannot be read is reported as that, not as an empty one', () => {
    // A file where the directory should be: readdir fails with ENOTDIR (a
    // permission error, EACCES, takes the same path; as root it cannot be
    // provoked with chmod).
    const notADir = join(TMP, 'raw-is-a-file');
    writeFileSync(notADir, 'x');
    const dest = join(TMP, 'kept-unreadable');
    assert.equal(keepRawRecording(notADir, dest), 'DEMO_KEEP_RAW: could not read the raw recording directory (ENOTDIR), nothing kept');
    assert.equal(existsSync(dest), false);
  });

  it('render() reports the copy and rethrows its own error', () => {
    const source = readFileSync(join(HERE, 'render.mjs'), 'utf8');
    const handler = /\} catch \(e\) \{\n([\s\S]*?)\n  \} finally \{/.exec(source.slice(source.indexOf('export async function render(')));
    assert.ok(handler, 'render() has a catch (e) ... finally');
    assert.match(handler[1], /if \(env\.DEMO_KEEP_RAW\) warn\(`render: \$\{keepRawRecording\(rawDir, env\.DEMO_KEEP_RAW\)\}`\);/);
    assert.match(handler[1], /\n    throw e;$/);
    assert.doesNotMatch(handler[1], /cpSync|mkdirSync/);
  });
});

// blackdetect's stderr for the given [start, end] intervals in seconds.
const blackdetect = (...intervals) =>
  ['Input #0, matroska,webm, from raw.webm:', ...intervals.map(([s, e]) => `[blackdetect @ 0x5] black_start:${s} black_end:${e} black_duration:${(e - s).toFixed(3)}`), 'video:0kB'].join('\n');
// A detect() that answers its one call with `answer` and records the filters.
function scripted(answer) {
  const filters = [];
  const detect = (filter) => {
    filters.push(filter);
    assert.equal(filters.length, 1, 'detect() called more than once');
    return answer;
  };
  return { detect, filters };
}
const failure = (fn) => {
  let error;
  assert.throws(fn, (e) => {
    error = e;
    return true;
  });
  assert.equal(error.constructor.name, 'RenderError');
  return error.message;
};

describe('the lead-in cut and its page-clock late bound', () => {
  // A page-clock estimate of 900 ms accepts a cut up to 980 ms (two 40 ms
  // frames of the 25 fps recording later), and any cut before that.
  it('parses every black interval, in order', () => {
    assert.deepEqual(parseBlackIntervals(blackdetect([0, 0.84], [3.2, 3.24])), [
      { start: 0, end: 0.84 },
      { start: 3.2, end: 3.24 },
    ]);
    assert.deepEqual(parseBlackIntervals('no black here'), []);
  });

  it('the late slack is two frames of the 25 fps recording', () => {
    assert.equal(RECORDING_FRAME_MS, 40);
    assert.equal(LEAD_IN_LATE_SLACK_MS, 80);
  });

  it('runs one detection, any black frame, and logs the cut, the estimate and the delta', () => {
    const { detect, filters } = scripted(blackdetect([0, 0.84]));
    const lead = detectLeadIn({ estimateMs: 900.4, detect });
    assert.deepEqual(filters, [LEAD_IN_FILTER]);
    assert.match(LEAD_IN_FILTER, /^blackdetect=d=0\.01:pix_th=[\d.]+:pic_th=[\d.]+$/);
    assert.equal(lead.cutSeconds, 0.84);
    assert.deepEqual(lead.black, { start: 0, end: 0.84 });
    assert.equal(lead.deltaMs, -60);
    assert.equal(leadInLine(lead, 900.4), 'lead-in cut 0.840 s, page-clock estimate 900 ms, delta -60 ms (late bound +80 ms)');
  });

  it('accepts a cut up to two frames after the estimate, and fails one a millisecond later', () => {
    assert.equal(detectLeadIn({ estimateMs: 900, detect: scripted(blackdetect([0, 0.98])).detect }).deltaMs, 80);
    assert.match(failure(() => detectLeadIn({ estimateMs: 900, detect: scripted(blackdetect([0, 0.981])).detect })), /^lead-in cut 0\.981 s is later than the page clock allows: .* delta 81 ms;/);
  });

  it('a late cut fails, with every number', () => {
    assert.equal(
      failure(() => detectLeadIn({ estimateMs: 900, detect: scripted(blackdetect([0.5, 1.2])).detect })),
      'lead-in cut 1.200 s is later than the page clock allows: page-clock estimate 900 ms, late bound 980 ms ' +
        '(estimate + 80 ms, two 25 fps frames), delta 300 ms; black interval 0.500-1.200 s',
    );
  });

  it('a cut far before the estimate passes: there is no early-side check', () => {
    // newPage() returning late under load puts the estimate hundreds of ms
    // after t0 in the recording; the cut is still correct.
    for (const [end, estimateMs, deltaMs] of [
      [0.84, 1300, -460],
      [0.12, 2000, -1880],
    ]) {
      const lead = detectLeadIn({ estimateMs, detect: scripted(blackdetect([0, end])).detect });
      assert.equal(lead.cutSeconds, end);
      assert.equal(lead.deltaMs, deltaMs);
    }
  });

  // The ambiguity message for the intervals `list` (as printed), with the
  // page clock at 905 ms.
  const ambiguous = (...list) =>
    `lead-in cut is ambiguous: ${list.length} black intervals, and the player's frames are never black, so only one can be the lead-in ` +
    '(the others are a start-up flash, or frames that froze or went blank): page-clock estimate 905 ms, late bound 985 ms ' +
    `(estimate + 80 ms, two 25 fps frames); black intervals ${list.join(', ')}`;

  it('more than one black interval fails as ambiguous, with every number: a blackout after t0 near the estimate', () => {
    // The reviewer's case: the player first appears at 0.640 s, a brief
    // blackout ends at 0.960 s, page clock 905 ms. Taking the end nearest
    // the estimate (0.960) put the second caption 340 ms before its cue.
    assert.equal(
      failure(() => detectLeadIn({ estimateMs: 905, detect: scripted(blackdetect([0, 0.64], [0.72, 0.96])).detect })),
      ambiguous('0.000-0.640 s (delta -265 ms)', '0.720-0.960 s (delta 55 ms)'),
    );
  });

  it('a start-up flash before the lead-in fails as ambiguous too', () => {
    // Black ending at 0.040 s, then the lead-in to 0.840 s: there is no
    // telling a flash before the lead-in from a blackout after t0.
    assert.equal(
      failure(() => detectLeadIn({ estimateMs: 905, detect: scripted(blackdetect([0, 0.04], [0.2, 0.84])).detect })),
      ambiguous('0.000-0.040 s (delta -865 ms)', '0.200-0.840 s (delta -65 ms)'),
    );
    // Black ending at 0.040 s and at 5.240 s: the nearest end (0.040) would
    // have left 5.1 s of black in the mp4.
    assert.equal(
      failure(() => detectLeadIn({ estimateMs: 905, detect: scripted(blackdetect([0, 0.04], [0.12, 5.24])).detect })),
      ambiguous('0.000-0.040 s (delta -865 ms)', '0.120-5.240 s (delta 4335 ms)'),
    );
  });

  it('a frozen tail after a valid lead-in fails as ambiguous', () => {
    // A valid lead-in (0.10-0.84 s), then a long black interval later.
    assert.equal(
      failure(() => detectLeadIn({ estimateMs: 905, detect: scripted(blackdetect([0.1, 0.84], [3, 7.5])).detect })),
      ambiguous('0.100-0.840 s (delta -65 ms)', '3.000-7.500 s (delta 6595 ms)'),
    );
    // Seen locally with 8 renders at once: the t0 frame, then 4.2 s of
    // black. Three intervals are ambiguous as well.
    assert.match(
      failure(() => detectLeadIn({ estimateMs: 1816, detect: scripted(blackdetect([0.28, 1.48], [1.52, 5.72])).detect })),
      /^lead-in cut is ambiguous: 2 black intervals, .*page-clock estimate 1816 ms, late bound 1896 ms .*; black intervals 0\.280-1\.480 s \(delta -336 ms\), 1\.520-5\.720 s \(delta 3904 ms\)$/,
    );
    assert.match(
      failure(() => detectLeadIn({ estimateMs: 905, detect: scripted(blackdetect([0, 0.3], [0.5, 0.84], [0.86, 0.95])).detect })),
      /^lead-in cut is ambiguous: 3 black intervals, /,
    );
  });

  it('no black interval at all fails, with the estimate', () => {
    assert.equal(
      failure(() => detectLeadIn({ estimateMs: 900, detect: scripted('nothing').detect })),
      'no black lead-in found in the recording: page-clock estimate 900 ms, late bound 980 ms (estimate + 80 ms, two 25 fps frames)',
    );
  });

  it('a recording whose frames froze after t0 fails instead of being cut seconds late', () => {
    // Seen under load: black from 0.12 to 5.24 s in a recording whose page
    // clock put t0 near 0.9 s.
    assert.match(
      failure(() => detectLeadIn({ estimateMs: 905, detect: scripted(blackdetect([0.12, 5.24])).detect })),
      /^lead-in cut 5\.240 s is later than the page clock allows: page-clock estimate 905 ms, late bound 985 ms .*, delta 4335 ms; black interval 0\.120-5\.240 s$/,
    );
  });
});

describe('render() and its page clock', () => {
  const source = readFileSync(join(HERE, 'render.mjs'), 'utf8');
  const record = source.slice(source.indexOf('async function record('), source.indexOf('export function publishFiles('));
  const body = source.slice(source.indexOf('export async function render('), source.indexOf('const USAGE'));

  it('takes the page-clock start before newPage() is called, and estimates t0 from it', () => {
    const start = /\n    const (\w+) = Date\.now\(\);\n(?:    \/\/.*\n)*    const page = await context\.newPage\(\);\n/.exec(record);
    assert.ok(start, 'Date.now() taken on the line before await context.newPage()');
    assert.equal(record.match(/Date\.now\(\)/g).length, 1, 'one Date.now() in record()');
    assert.match(record, new RegExp(`leadInEstimateMs: report\\.t0Epoch - ${start[1]} \\}`));
  });

  it('logs the lead-in cut line of every render, once, after the cut is found', () => {
    const logged = body.match(/\blog\(`render: \$\{leadInLine\(lead, leadInEstimateMs\)\}`\);/g);
    assert.equal(logged?.length, 1, 'render() logs leadInLine(lead, leadInEstimateMs)');
    assert.ok(body.indexOf(logged[0]) > body.indexOf('lead = detectLeadIn('), 'logged after detectLeadIn');
    assert.ok(body.indexOf(logged[0]) < body.indexOf("'ffmpeg encode'"), 'logged before the encode');
  });
});

describe('chapters are refused until the milestone render exists', () => {
  it('refuses a record list with a chapter, and passes one without', () => {
    assert.throws(() => refuseChapters([{ type: 'chapter', step: 0, text: 'M1a-1: A' }, { type: 'caption', step: 1, text: 'x' }]), (e) => e instanceof RenderError && /chapters are not rendered yet/.test(e.message));
    assert.doesNotThrow(() => refuseChapters([{ type: 'caption', step: 0, text: 'x' }]));
    assert.doesNotThrow(() => refuseChapters([]));
  });

  // render() needs Chromium, so the call is pinned in the source: the guard
  // runs right after the transcript is read and before the tools are needed.
  it('render() calls the guard after reading the transcript and before the tools', () => {
    const src = readFileSync(join(HERE, 'render.mjs'), 'utf8');
    const body = src.slice(src.indexOf('export async function render('));
    const read = body.indexOf('recordsFromBytes(bytes');
    const guard = body.indexOf('refuseChapters(records);');
    const tools = body.indexOf('requireTools(env)');
    assert.ok(read > 0 && read < guard && guard < tools, 'refuseChapters(records) must sit between recordsFromBytes and requireTools');
  });
});

describe('paths in render messages are printable', () => {
  // Built from code points, so this file holds no invisible character.
  const ZWSP = String.fromCodePoint(0x200b);
  const LSEP = String.fromCodePoint(0x2028);
  const dir = join(TMP, `zw${ZWSP}sp${LSEP}x`);
  mkdirSync(dir);
  const shown = `${join(TMP, 'zw<U+200B>sp<U+2028>x')}/bad.jsonl`;
  const bad = join(dir, 'bad.jsonl');
  writeFileSync(bad, '{"step":0,"type":"output","text":"Bearer abc123"}\n');
  const raw = (s) => s.includes(ZWSP) || s.includes(LSEP);

  it('render() names an invalid transcript with its invisible characters escaped (it validates before any browser)', async () => {
    await assert.rejects(render(bad, join(TMP, 'never-out'), { env: { PATH: process.env.PATH } }), (e) => {
      assert.equal(e.message, `${shown}:1: Bearer credential in "text"`);
      assert.ok(!raw(e.message));
      return true;
    });
  });

  it('render() names a transcript it cannot read with its invisible characters escaped', async () => {
    await assert.rejects(render(join(dir, 'missing.jsonl'), join(TMP, 'never-out'), { env: { PATH: process.env.PATH } }), (e) => {
      assert.ok(!raw(e.message), JSON.stringify(e.message));
      assert.ok(e.message.includes(join(TMP, 'zw<U+200B>sp<U+2028>x')), e.message);
      return true;
    });
  });

  it('the render CLI prints the escaped path, and no raw invisible character', () => {
    const r = spawnSync(process.execPath, [join(HERE, 'render.mjs'), bad, '--out', join(TMP, 'never-out')], { encoding: 'utf8', env: { PATH: process.env.PATH } });
    assert.equal(r.status, 1);
    assert.equal(r.stderr, `render: ${shown}:1: Bearer credential in "text"\n`);
    assert.ok(!raw(r.stdout + r.stderr));
  });
});

describe('--out and DEMO_KEEP_RAW paths in render messages are printable', () => {
  // Built from code points, so this file holds no invisible character.
  const ZWSP = String.fromCodePoint(0x200b);
  const raw = (s) => s.includes(ZWSP);
  const base = join(TMP, `out${ZWSP}x`);
  const shownBase = join(TMP, 'out<U+200B>x');
  mkdirSync(base);
  const rawDir = join(TMP, 'raw-for-escape');
  mkdirSync(rawDir);
  writeFileSync(join(rawDir, 'page.webm'), 'raw recording');

  it('keepRawRecording names its destination escaped, on success and on failure', () => {
    assert.equal(keepRawRecording(rawDir, join(base, 'kept')), `kept the raw recording in ${shownBase}/kept`);
    writeFileSync(join(base, 'a-file'), 'x');
    assert.equal(keepRawRecording(rawDir, join(base, 'a-file', 'below')), `DEMO_KEEP_RAW: could not keep the raw recording in ${shownBase}/a-file/below (ENOTDIR)`);
  });

  it('an --out directory that cannot be created is named escaped', () => {
    writeFileSync(join(base, 'blocker'), 'x');
    assert.throws(() => R.makeOutDir(join(base, 'blocker', 'out')), (e) => e instanceof RenderError && e.message === `--out ${shownBase}/blocker/out: cannot create: ENOTDIR`);
  });

  it('publishFiles names an --out directory it cannot write escaped', () => {
    const bytes = readFileSync(SAMPLE);
    assert.throws(
      () => publishFiles({ outDir: join(base, 'missing'), name: 'm', bytes, records: recordsFromBytes(bytes, SAMPLE) }),
      (e) => e instanceof RenderError && e.message === `--out ${shownBase}/missing: cannot write: ENOENT`,
    );
  });

  it('the list of written files is escaped', () => {
    const files = { mp4: join(base, 'm.mp4'), vtt: join(base, 'm.vtt'), transcript: join(base, 'm.transcript.jsonl'), sums: join(base, 'SHA256SUMS') };
    assert.equal(R.wroteLine(files), `wrote ${shownBase}/m.mp4, ${shownBase}/m.vtt, ${shownBase}/m.transcript.jsonl, ${shownBase}/SHA256SUMS`);
  });

  it('a failed tool run (the encode names the --out path) is reported escaped', () => {
    assert.throws(() => R.run(process.execPath, ['-e', 'process.exit(3)', join(base, 'm.mp4')], 'ffmpeg encode'), (e) => {
      assert.ok(e instanceof RenderError);
      assert.ok(e.message.startsWith(`ffmpeg encode failed (exit 3): ${process.execPath} -e process.exit(3) ${shownBase}/m.mp4\n`), e.message);
      assert.ok(!raw(e.message));
      return true;
    });
    // ffmpeg echoes its output path on stderr: the tail is escaped per line.
    const echo = `process.stderr.write('Output #0, to ' + process.argv[1] + '\\nline two\\n'); process.exit(1)`;
    assert.throws(() => R.run(process.execPath, ['-e', echo, join(base, 'm.mp4')], 'ffmpeg encode'), (e) => {
      assert.ok(e.message.endsWith(`\nOutput #0, to ${shownBase}/m.mp4\nline two\n`), JSON.stringify(e.message));
      assert.ok(!raw(e.message));
      return true;
    });
    assert.throws(() => R.run(join(base, 'no-such-ffmpeg'), [], 'ffmpeg'), (e) => e.message === `ffmpeg not found (${shownBase}/no-such-ffmpeg): install it (Ubuntu: apt-get install ffmpeg) or set its path`);
  });

  it('the render CLI escapes an unexpected argument', () => {
    const r = spawnSync(process.execPath, [join(HERE, 'render.mjs'), SAMPLE, '--out', base, `--bad${ZWSP}`], { encoding: 'utf8', env: { PATH: process.env.PATH } });
    assert.equal(r.status, 2);
    assert.ok(r.stderr.startsWith('render: unexpected argument "--bad<U+200B>"\n'), r.stderr);
    assert.ok(!raw(r.stdout + r.stderr));
  });

  it('render() reports the written files and the raw recording through the escaping helpers', () => {
    const source = readFileSync(join(HERE, 'render.mjs'), 'utf8');
    const body = source.slice(source.indexOf('export async function render('), source.indexOf('const USAGE'));
    assert.match(body, /log\(`render: \$\{wroteLine\(result\)\}`\);/);
    assert.match(body, /makeOutDir\(outDir\);/);
    assert.doesNotMatch(body, /mkdirSync\(outDir/);
  });
});
