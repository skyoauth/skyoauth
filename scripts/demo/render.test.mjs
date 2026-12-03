// Pure tests of render.mjs (no browser, no ffmpeg):
//   node --test scripts/demo/render.test.mjs
//
// The transcript is read once: validation, captions, the published copy and
// its checksum come from that snapshot, never from the input path again.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  HEIGHT,
  LEAD_IN_FILTER,
  LEAD_IN_LATE_SLACK_MS,
  RECORDING_FRAME_MS,
  RenderError,
  TERMINAL_MAX_GREY,
  TERMINAL_MIN_GREY,
  TERMINAL_ROWS,
  TITLE_BAR_MIN_GREY,
  TITLE_BAR_ROWS,
  WIDTH,
  checkPlayerFrame,
  checkRecordingCovers,
  detectLeadIn,
  keepRawRecording,
  leadInLine,
  outputName,
  parseBlackIntervals,
  prepareTranscript,
  publishStaged,
  render,
} from './render.mjs';
import * as R from './render.mjs';
import { recordsFromBytes } from './transcript.mjs';
import timing from './timing.js';
import { toChaptersVtt, toVtt } from './vtt.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const SAMPLE = join(HERE, 'sample', 'sample.transcript.jsonl');
const TMP = mkdtempSync(join(tmpdir(), 'demo-render-test-'));
after(() => rmSync(TMP, { recursive: true, force: true }));
const sha256 = (b) => createHash('sha256').update(b).digest('hex');

describe('the transcript snapshot', () => {
  it('publishes the snapshot, even when the input file has changed since it was read', async () => {
    const input = join(TMP, 'snap.transcript.jsonl');
    writeFileSync(input, readFileSync(SAMPLE));
    const bytes = readFileSync(input);
    const records = recordsFromBytes(bytes, input);
    const prepared = prepareTranscript(input);
    // The file changes after the read (here to a transcript that would fail).
    writeFileSync(input, '{"step":0,"type":"output","text":"Bearer abc123"}\n');
    assert.equal(prepared.name, 'snap');
    assert.deepEqual(prepared.played, records);
    assert.deepEqual([...prepared.files.keys()], ['snap.vtt', 'snap.transcript.jsonl']);
    const out = mkdtempSync(join(TMP, 'out-'));
    // What render() publishes: the mp4 and these files, through publishStaged.
    const names = ['snap.mp4', ...prepared.files.keys()];
    const { paths, sums } = await publishStaged({
      outDir: out,
      names,
      produce: (staging) => {
        writeFileSync(join(staging, 'snap.mp4'), 'not a video');
        for (const [n, b] of prepared.files) writeFileSync(join(staging, n), b);
      },
    });
    assert.deepEqual(readFileSync(paths[2]), bytes);
    assert.equal(readFileSync(paths[1], 'utf8'), toVtt(records));
    const listed = Object.fromEntries(
      readFileSync(sums, 'utf8')
        .trimEnd()
        .split('\n')
        .map((l) => l.split('  ').reverse()),
    );
    assert.deepEqual(Object.keys(listed), ['snap.mp4', 'snap.transcript.jsonl', 'snap.vtt']);
    assert.equal(listed['snap.transcript.jsonl'], sha256(bytes));
    assert.equal(listed['snap.vtt'], sha256(readFileSync(paths[1])));
  });

  it('render() reads the input path once and never copies or re-reads it', () => {
    const source = readFileSync(join(HERE, 'render.mjs'), 'utf8');
    const body = source.slice(source.indexOf('export function prepareTranscript('), source.indexOf('export function prepareMilestone('));
    // The one read is readSnapshot(), whose body is a single readFileSync
    // of its path; prepareTranscript() calls it once and reads nothing else,
    // and render() reads only through prepareTranscript().
    const snapshot = source.slice(source.indexOf('export function readSnapshot('), source.indexOf('export function checkOutputName('));
    assert.equal(snapshot.match(/readFileSync\(/g)?.length, 1, 'one read in readSnapshot()');
    assert.match(snapshot, /return readFileSync\(path\);/);
    assert.equal(body.match(/readFileSync\(/g), null, 'no direct read in prepareTranscript()');
    assert.equal(body.match(/readSnapshot\(/g)?.length, 1, 'one read in prepareTranscript()');
    assert.match(body, /const bytes = readSnapshot\(transcriptPath, label\);/);
    assert.match(body, /recordsFromBytes\(bytes, label/);
    assert.match(body, /streamOutputs\(\{ name, transcriptBytes: bytes, played \}\)/);
    const renderBody = source.slice(source.indexOf('export async function render('), source.indexOf('export async function renderMilestone('));
    assert.match(renderBody, /= prepareTranscript\(transcriptPath, o\);/);
    assert.doesNotMatch(renderBody, /readFileSync|readSnapshot/);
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

  it('render() reports the copy, into <DEMO_KEEP_RAW>/<name>/, and rethrows its own error', () => {
    const source = readFileSync(join(HERE, 'render.mjs'), 'utf8');
    const handler = /\} catch \(e\) \{\n([\s\S]*?)\n  \} finally \{/.exec(source.slice(source.indexOf('async function renderStream(')));
    assert.ok(handler, 'renderStream() has a catch (e) ... finally');
    assert.match(handler[1], /if \(env\.DEMO_KEEP_RAW\) warn\(`render: \$\{keepRawRecording\(rawDir, join\(env\.DEMO_KEEP_RAW, name\)\)\}`\);/);
    assert.match(handler[1], /\n    throw e;$/);
    assert.doesNotMatch(handler[1], /cpSync|mkdirSync/);
  });
});

// blackdetect's stderr for the given [start, end] intervals in seconds.
const blackdetect = (...intervals) =>
  ['Input #0, matroska,webm, from raw.webm:', ...intervals.map(([s, e]) => `[blackdetect @ 0x5] black_start:${s} black_end:${e} black_duration:${(e - s).toFixed(3)}`), 'video:0kB'].join('\n');
// An 8-bit grey WIDTH x HEIGHT frame: `titleBar` over rows 0-35, `terminal`
// down to the caption bar, `caption` below, and, when `text`, dark title
// text in the title bar and light lines in the terminal (as the player
// draws them). PLAYER is the player as a recording shows it (measured 213
// and 27 for an empty terminal).
function greyFrame({ titleBar, terminal, caption = terminal, text = false }) {
  const g = Buffer.alloc(WIDTH * HEIGHT, caption);
  g.fill(titleBar, 0, 36 * WIDTH);
  g.fill(terminal, 36 * WIDTH, (HEIGHT - 112) * WIDTH);
  if (text) {
    for (let y = 10; y < 26; y++) g.fill(36, y * WIDTH + 16, y * WIDTH + 300);
    for (let y = 48; y < HEIGHT - 112 - 12; y += 22) {
      for (let x = 24; x < 1000; x += 3) g[(y + 8) * WIDTH + x] = 230;
    }
  }
  return g;
}
const PLAYER = greyFrame({ titleBar: 213, terminal: 27, caption: 14, text: true });
const BLANK_WHITE = Buffer.alloc(WIDTH * HEIGHT, 255);
const BLACK = Buffer.alloc(WIDTH * HEIGHT, 0);

// A recording as frameAt() sees it: `spans` are [untilSeconds, frame] in
// order, each frame shown until its time (the last one until Infinity).
const recording =
  (...spans) =>
  (seconds) =>
    spans.find(([until]) => seconds < until)[1];

// A detect() that answers its one call with `answer`, and a frameAt() that
// answers with `frame` (a frame, or a function of the time); both record
// their calls.
function scripted(answer, frame = PLAYER) {
  const filters = [];
  const seeks = [];
  const detect = (filter) => {
    filters.push(filter);
    assert.equal(filters.length, 1, 'detect() called more than once');
    return answer;
  };
  const frameAt = (seconds) => {
    seeks.push(seconds);
    return typeof frame === 'function' ? frame(seconds) : frame;
  };
  return { detect, frameAt, filters, seeks };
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
    const { detect, frameAt, filters, seeks } = scripted(blackdetect([0, 0.84]));
    const lead = detectLeadIn({ estimateMs: 900.4, detect, frameAt });
    assert.deepEqual(filters, [LEAD_IN_FILTER]);
    assert.deepEqual(seeks, [0.84], 'the frame at the cut is checked');
    assert.match(LEAD_IN_FILTER, /^blackdetect=d=0\.01:pix_th=[\d.]+:pic_th=[\d.]+$/);
    assert.equal(lead.cutSeconds, 0.84);
    assert.deepEqual(lead.black, { start: 0, end: 0.84 });
    assert.equal(lead.deltaMs, -60);
    assert.equal(leadInLine(lead, 900.4), 'lead-in cut 0.840 s, page-clock estimate 900 ms, delta -60 ms (late bound +80 ms)');
  });

  it('accepts a cut up to two frames after the estimate, and fails one a millisecond later', () => {
    assert.equal(detectLeadIn({ estimateMs: 900, ...scripted(blackdetect([0, 0.98])) }).deltaMs, 80);
    assert.match(failure(() => detectLeadIn({ estimateMs: 900, ...scripted(blackdetect([0, 0.981])) })), /^lead-in cut 0\.981 s is later than the page clock allows: .* delta 81 ms;/);
  });

  it('a late cut fails, with every number', () => {
    assert.equal(
      failure(() => detectLeadIn({ estimateMs: 900, ...scripted(blackdetect([0.5, 1.2])) })),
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
      const lead = detectLeadIn({ estimateMs, ...scripted(blackdetect([0, end])) });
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
      failure(() => detectLeadIn({ estimateMs: 905, ...scripted(blackdetect([0, 0.64], [0.72, 0.96])) })),
      ambiguous('0.000-0.640 s (delta -265 ms)', '0.720-0.960 s (delta 55 ms)'),
    );
  });

  it('a start-up flash before the lead-in fails as ambiguous too', () => {
    // Black ending at 0.040 s, then the lead-in to 0.840 s: there is no
    // telling a flash before the lead-in from a blackout after t0.
    assert.equal(
      failure(() => detectLeadIn({ estimateMs: 905, ...scripted(blackdetect([0, 0.04], [0.2, 0.84])) })),
      ambiguous('0.000-0.040 s (delta -865 ms)', '0.200-0.840 s (delta -65 ms)'),
    );
    // Black ending at 0.040 s and at 5.240 s: the nearest end (0.040) would
    // have left 5.1 s of black in the mp4.
    assert.equal(
      failure(() => detectLeadIn({ estimateMs: 905, ...scripted(blackdetect([0, 0.04], [0.12, 5.24])) })),
      ambiguous('0.000-0.040 s (delta -865 ms)', '0.120-5.240 s (delta 4335 ms)'),
    );
  });

  it('a frozen tail after a valid lead-in fails as ambiguous', () => {
    // A valid lead-in (0.10-0.84 s), then a long black interval later.
    assert.equal(
      failure(() => detectLeadIn({ estimateMs: 905, ...scripted(blackdetect([0.1, 0.84], [3, 7.5])) })),
      ambiguous('0.100-0.840 s (delta -65 ms)', '3.000-7.500 s (delta 6595 ms)'),
    );
    // Seen locally with 8 renders at once: the t0 frame, then 4.2 s of
    // black. Three intervals are ambiguous as well.
    assert.match(
      failure(() => detectLeadIn({ estimateMs: 1816, ...scripted(blackdetect([0.28, 1.48], [1.52, 5.72])) })),
      /^lead-in cut is ambiguous: 2 black intervals, .*page-clock estimate 1816 ms, late bound 1896 ms .*; black intervals 0\.280-1\.480 s \(delta -336 ms\), 1\.520-5\.720 s \(delta 3904 ms\)$/,
    );
    assert.match(
      failure(() => detectLeadIn({ estimateMs: 905, ...scripted(blackdetect([0, 0.3], [0.5, 0.84], [0.86, 0.95])) })),
      /^lead-in cut is ambiguous: 3 black intervals, /,
    );
  });

  it('no black interval at all fails, with the estimate', () => {
    assert.equal(
      failure(() => detectLeadIn({ estimateMs: 900, ...scripted('nothing') })),
      'no black lead-in found in the recording: page-clock estimate 900 ms, late bound 980 ms (estimate + 80 ms, two 25 fps frames)',
    );
  });

  it('a recording whose frames froze after t0 fails instead of being cut seconds late', () => {
    // Seen under load: black from 0.12 to 5.24 s in a recording whose page
    // clock put t0 near 0.9 s.
    assert.match(
      failure(() => detectLeadIn({ estimateMs: 905, ...scripted(blackdetect([0.12, 5.24])) })),
      /^lead-in cut 5\.240 s is later than the page clock allows: page-clock estimate 905 ms, late bound 985 ms .*, delta 4335 ms; black interval 0\.120-5\.240 s$/,
    );
  });
});

describe('the frame at the lead-in cut must show the player', () => {
  it('accepts the player: a light title bar over a dark terminal, text included', () => {
    const f = checkPlayerFrame(PLAYER);
    assert.deepEqual(f.problems, []);
    assert.ok(f.titleBar > 190 && f.titleBar < 213, `title bar ${f.titleBar}`);
    assert.ok(f.terminal > 27 && f.terminal < 60, `terminal ${f.terminal}`);
    // The regions are the player's: the title bar's 36 rows, the terminal
    // down to the 112-row caption bar.
    assert.deepEqual(TITLE_BAR_ROWS, { top: 0, bottom: 36 });
    assert.deepEqual(TERMINAL_ROWS, { top: 36, bottom: 608 });
  });

  it('refuses a blank white frame: no dark terminal', () => {
    assert.deepEqual(checkPlayerFrame(BLANK_WHITE).problems, ['no dark terminal (rows 36-607 mean grey 255.0, at most 100 allowed)']);
    // Light where the title bar is, light below it: the title bar alone
    // does not make the player.
    assert.deepEqual(checkPlayerFrame(greyFrame({ titleBar: 213, terminal: 240, caption: 240 })).problems, ['no dark terminal (rows 36-607 mean grey 240.0, at most 100 allowed)']);
  });

  it('refuses a black or dark frame with no title bar: no light title bar', () => {
    assert.deepEqual(checkPlayerFrame(BLACK).problems, [
      'no light title bar (rows 0-35 mean grey 0.0, at least 150 needed)',
      'no terminal background (rows 36-607 mean grey 0.0, at least 10 needed)',
    ]);
    // The player's dark terminal and caption bar with no title bar above.
    assert.deepEqual(checkPlayerFrame(greyFrame({ titleBar: 27, terminal: 27, caption: 14, text: true })).problems.length, 1);
    assert.match(checkPlayerFrame(greyFrame({ titleBar: 27, terminal: 27, caption: 14 })).problems[0], /^no light title bar /);
  });

  it('refuses a frame with neither, and a missing or wrong-size frame', () => {
    // Mid grey: the title bar too dark, the terminal too light.
    assert.deepEqual(checkPlayerFrame(Buffer.alloc(WIDTH * HEIGHT, 128)).problems, [
      'no light title bar (rows 0-35 mean grey 128.0, at least 150 needed)',
      'no dark terminal (rows 36-607 mean grey 128.0, at most 100 allowed)',
    ]);
    assert.deepEqual(checkPlayerFrame(Buffer.alloc(0)).problems, ['no 1280x720 frame (0 bytes of grey)']);
    assert.deepEqual(checkPlayerFrame(undefined).problems, ['no 1280x720 frame (0 bytes of grey)']);
    assert.deepEqual(checkPlayerFrame(Buffer.alloc(640 * 360, 0)).problems, ['no 1280x720 frame (230400 bytes of grey)']);
  });

  it('refuses a light strip over black: the terminal must be the player\'s dark grey, not black', () => {
    // A light title bar over a pure black terminal (and caption bar).
    assert.deepEqual(checkPlayerFrame(greyFrame({ titleBar: 213, terminal: 0, caption: 0 })).problems, [
      'no terminal background (rows 36-607 mean grey 0.0, at least 10 needed)',
    ]);
    // The same with the player's text on it: still too dark.
    assert.match(checkPlayerFrame(greyFrame({ titleBar: 213, terminal: 0, caption: 0, text: true })).problems.join(), /^no terminal background \(rows 36-607 mean grey [0-9]\.\d, at least 10 needed\)$/);
  });

  it('the thresholds are inclusive: title bar at least 150, terminal 10 to 100', () => {
    assert.equal(TITLE_BAR_MIN_GREY, 150);
    assert.equal(TERMINAL_MIN_GREY, 10);
    assert.equal(TERMINAL_MAX_GREY, 100);
    assert.deepEqual(checkPlayerFrame(greyFrame({ titleBar: 150, terminal: 100 })).problems, []);
    assert.deepEqual(checkPlayerFrame(greyFrame({ titleBar: 150, terminal: 10 })).problems, []);
    assert.match(checkPlayerFrame(greyFrame({ titleBar: 149, terminal: 100 })).problems.join(), /^no light title bar /);
    assert.match(checkPlayerFrame(greyFrame({ titleBar: 150, terminal: 101 })).problems.join(), /^no dark terminal /);
    assert.match(checkPlayerFrame(greyFrame({ titleBar: 150, terminal: 9 })).problems.join(), /^no terminal background /);
  });

  it("the reviewer's case fails: one black frame, then blank white until the player at 0.640 s", () => {
    // A 25 fps capture: black 0-0.040 s, blank white 0.040-0.640 s, then
    // the player. blackdetect finds one interval, 0-0.040 s, inside the
    // late bound (delta -865 ms), so the clock alone took a 0.040 s cut.
    const s = scripted(blackdetect([0, 0.04]), BLANK_WHITE);
    assert.equal(
      failure(() => detectLeadIn({ estimateMs: 905, ...s })),
      'lead-in cut 0.040 s does not show the player: the frame at the cut has no dark terminal (rows 36-607 mean grey 255.0, at most 100 allowed); ' +
        'the recording likely caught a black start-up frame and none of the lead-in: page-clock estimate 905 ms, late bound 985 ms ' +
        '(estimate + 80 ms, two 25 fps frames), delta -865 ms; black interval 0.000-0.040 s',
    );
    assert.deepEqual(s.seeks, [0.04], 'the frame at the cut, and only it, was looked at');
    // The same cut with the player in its frame passes.
    assert.equal(detectLeadIn({ estimateMs: 905, ...scripted(blackdetect([0, 0.04])) }).cutSeconds, 0.04);
  });

  it('a black start-up frame followed by a black page with no title bar fails on the title bar', () => {
    assert.match(
      failure(() => detectLeadIn({ estimateMs: 905, ...scripted(blackdetect([0, 0.84]), BLACK) })),
      /^lead-in cut 0\.840 s does not show the player: the frame at the cut has no light title bar \(rows 0-35 mean grey 0\.0, at least 150 needed\) and no terminal background \(.*\); /,
    );
  });

  // The blackout message for black interval `interval`, cut and
  // estimate 905 ms, the player seen at `before` seconds.
  const blackout = (interval, before, deltaMs) =>
    `lead-in cut ${interval[1].toFixed(3)} s: the player was visible before the black interval (a blackout, not the lead-in): ` +
    `the frame at ${before.toFixed(3)} s, one recording frame before it, shows the player (title bar mean grey ${checkPlayerFrame(PLAYER).titleBar.toFixed(1)}, ` +
    `terminal ${checkPlayerFrame(PLAYER).terminal.toFixed(1)}): page-clock estimate 905 ms, late bound 985 ms (estimate + 80 ms, two 25 fps frames), ` +
    `delta ${deltaMs} ms; black interval ${interval[0].toFixed(3)}-${interval[1].toFixed(3)} s`;
  // The message for a recording whose frame 0 shows the player.
  const atStart = (interval, deltaMs) =>
    `lead-in cut ${interval[1].toFixed(3)} s: the player was visible at the start of the recording (a blackout, not the lead-in): ` +
    `the frame at 0.000 s shows the player (title bar mean grey ${checkPlayerFrame(PLAYER).titleBar.toFixed(1)}, ` +
    `terminal ${checkPlayerFrame(PLAYER).terminal.toFixed(1)}): page-clock estimate 905 ms, late bound 985 ms (estimate + 80 ms, two 25 fps frames), ` +
    `delta ${deltaMs} ms; black interval ${interval[0].toFixed(3)}-${interval[1].toFixed(3)} s`;

  it('a blackout after the player fails: player 0-0.16 s, then black 0.16-0.24 s', () => {
    // No lead-in in the recording: the player from its first frame, then
    // two black frames. Cut at 0.240 s, the second caption would show at
    // 1.000 s for its 1.240 s cue. Frame 0 already shows the player.
    const s = scripted(blackdetect([0.16, 0.24]), recording([0.16, PLAYER], [0.24, BLACK], [Infinity, PLAYER]));
    assert.equal(failure(() => detectLeadIn({ estimateMs: 905, ...s })), atStart([0.16, 0.24], -665));
    assert.deepEqual(s.seeks, [0.24, 0], 'the frame at the cut, then frame 0');
  });

  it('a blackout after the player fails on frame 0 when a blank frame comes between them', () => {
    // The player from frame 0, a blank white frame, then black 0.16-0.24 s:
    // the frame just before the black is blank, frame 0 is the player.
    const s = scripted(blackdetect([0.16, 0.24]), recording([0.08, PLAYER], [0.16, BLANK_WHITE], [0.24, BLACK], [Infinity, PLAYER]));
    assert.equal(failure(() => detectLeadIn({ estimateMs: 905, ...s })), atStart([0.16, 0.24], -665));
    assert.deepEqual(s.seeks, [0.24, 0]);
  });

  it('a blackout after the player fails: white, the player at 0.40 s, black 0.64-0.96 s', () => {
    const s = scripted(blackdetect([0.64, 0.96]), recording([0.4, BLANK_WHITE], [0.64, PLAYER], [0.96, BLACK], [Infinity, PLAYER]));
    assert.equal(failure(() => detectLeadIn({ estimateMs: 905, ...s })), blackout([0.64, 0.96], 0.6, 55));
    assert.deepEqual(s.seeks, [0.96, 0, 0.6], 'the cut, frame 0 (blank), then the frame before the black');
  });

  it('a lead-in after a blank start-up page passes: white, then black 0.20-0.84 s, then the player', () => {
    const s = scripted(blackdetect([0.2, 0.84]), recording([0.2, BLANK_WHITE], [0.84, BLACK], [Infinity, PLAYER]));
    const lead = detectLeadIn({ estimateMs: 905, ...s });
    assert.equal(lead.cutSeconds, 0.84);
    assert.deepEqual(s.seeks, [0.84, 0, 0.16], 'frame 0 and the frame before the black were looked at');
    // A black start-up frame before the lead-in passes too.
    assert.equal(detectLeadIn({ estimateMs: 905, ...scripted(blackdetect([0.2, 0.84]), recording([0.2, BLACK], [0.84, BLACK], [Infinity, PLAYER])) }).cutSeconds, 0.84);
  });

  it('a lead-in one frame after the start looks at frame 0 once', () => {
    // Black from 0.04 s: the frame before the black is frame 0 itself.
    const s = scripted(blackdetect([0.04, 0.84]), recording([0.04, BLANK_WHITE], [0.84, BLACK], [Infinity, PLAYER]));
    assert.equal(detectLeadIn({ estimateMs: 905, ...s }).cutSeconds, 0.84);
    assert.deepEqual(s.seeks, [0.84, 0]);
  });

  it('a lead-in from the first frame looks at no frame before it', () => {
    const s = scripted(blackdetect([0, 0.84]), recording([0.84, BLACK], [Infinity, PLAYER]));
    assert.equal(detectLeadIn({ estimateMs: 905, ...s }).cutSeconds, 0.84);
    assert.deepEqual(s.seeks, [0.84]);
  });

  it('returns the measured frame of an accepted cut', () => {
    const lead = detectLeadIn({ estimateMs: 905, ...scripted(blackdetect([0, 0.84])) });
    assert.deepEqual(lead.frame, checkPlayerFrame(PLAYER));
  });

  it('looks at no frame when the black intervals already fail the cut', () => {
    for (const answer of ['nothing', blackdetect([0, 0.3], [0.5, 0.84]), blackdetect([0.12, 5.24])]) {
      const s = scripted(answer, BLANK_WHITE);
      failure(() => detectLeadIn({ estimateMs: 905, ...s }));
      assert.deepEqual(s.seeks, []);
    }
  });

  it('frameAt is required: the frame at the cut is never skipped', () => {
    const { detect } = scripted(blackdetect([0, 0.84]));
    assert.throws(() => detectLeadIn({ estimateMs: 905, detect }), /^TypeError: detectLeadIn: frameAt\(seconds\) is required/);
  });
});

describe('the recording covers the timeline, to within one recording frame', () => {
  it('passes a recording one frame short, and fails one a millisecond shorter', () => {
    // 10.000 s after the cut; the allowance is RECORDING_FRAME_MS (40 ms).
    assert.doesNotThrow(() => checkRecordingCovers({ rawSeconds: 10.5, cutSeconds: 0.5, totalMs: 10000 }));
    assert.doesNotThrow(() => checkRecordingCovers({ rawSeconds: 10.5, cutSeconds: 0.5, totalMs: 10000 + RECORDING_FRAME_MS - 1 }));
    assert.equal(
      failure(() => checkRecordingCovers({ rawSeconds: 10.5, cutSeconds: 0.5, totalMs: 10000 + RECORDING_FRAME_MS + 1 })),
      'the recording holds 10.000 s after t0, the timeline needs 10.041 s',
    );
  });

  it('compares whole milliseconds: inexact seconds exactly one frame short pass', () => {
    // 3.28 - 0.8 is 2.4799999999999995 in floating point: 2.480 s, 40 ms
    // short of 2.520 s, is one frame short and must pass.
    assert.doesNotThrow(() => checkRecordingCovers({ rawSeconds: 3.28, cutSeconds: 0.8, totalMs: 2520 }));
    assert.doesNotThrow(() => checkRecordingCovers({ rawSeconds: 3.28, cutSeconds: 0.8, totalMs: 2519 }));
    assert.equal(
      failure(() => checkRecordingCovers({ rawSeconds: 3.28, cutSeconds: 0.8, totalMs: 2521 })),
      'the recording holds 2.480 s after t0, the timeline needs 2.521 s',
    );
  });

  it('rounds both times to whole milliseconds', () => {
    // 8.04 * 1000 is 8039.999999999999: without Math.round on rawSeconds
    // this recording, exactly one frame short, failed.
    assert.doesNotThrow(() => checkRecordingCovers({ rawSeconds: 8.04, cutSeconds: 0.04, totalMs: 8040 }));
    // 2.007 * 1000 is 2007.0000000000002 (a blackdetect time off the 25 fps
    // grid): without Math.round on cutSeconds this one failed.
    assert.doesNotThrow(() => checkRecordingCovers({ rawSeconds: 4.007, cutSeconds: 2.007, totalMs: 2040 }));
  });

  it('render() uses it, with no hardcoded frame length', () => {
    const source = readFileSync(join(HERE, 'render.mjs'), 'utf8');
    const body = source.slice(source.indexOf('async function renderStream('), source.indexOf('function optionsOf('));
    assert.match(body, /\n        checkRecordingCovers\(\{ rawSeconds, cutSeconds: leadIn, totalMs \}\);\n/);
    const covers = source.slice(source.indexOf('export function checkRecordingCovers('), source.indexOf('function probeDurationSeconds('));
    assert.match(covers, /\+ RECORDING_FRAME_MS < totalMs/);
    assert.doesNotMatch(source.replace(/^\s*\/\/.*$/gm, ''), /\b0\.04\b/, 'no 0.04 literal in render.mjs code');
  });
});

describe('render() and its page clock', () => {
  const source = readFileSync(join(HERE, 'render.mjs'), 'utf8');
  const record = source.slice(source.indexOf('async function record('), source.indexOf('export const COMMIT'));
  const body = source.slice(source.indexOf('async function renderStream('), source.indexOf('function optionsOf('));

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

  it('finds the cut with ffmpeg probes that check the frame the encode starts from', () => {
    assert.match(body, /lead = detectLeadIn\(\{ estimateMs: leadInEstimateMs, \.\.\.ffmpegLeadInProbes\(ffmpeg, rawPath, mediaTimeoutMs\) \}\);/);
    const probes = source.slice(source.indexOf('export function ffmpegLeadInProbes('), source.indexOf('export function checkRecordingCovers('));
    assert.match(probes, /frameAt: \(seconds\) =>/);
    // The same seek as the encode: -ss after -i, one spelling. The encode's
    // -ss comes after its last -i (an output option, as in the probe):
    // checked on encodeArgs below.
    assert.match(probes, /'-i', rawPath, '-ss', seekArg\(seconds\), '-frames:v', '1'/);
    assert.match(body, /run\(ffmpeg, encodeArgs\(\{ rawPath, metadata, cutSeconds: leadIn, totalMs, out: join\(staging, mp4\) \}\), 'ffmpeg encode', \{ timeoutMs: mediaTimeoutMs \}\);/);
  });
});

describe('render() configuration and path errors never print a configured value (follow-up to #225)', () => {
  const SECRET = 'render-secret-not-real-77';
  const keyFile = (dir, seed) => {
    const f = join(dir, `k-${Math.random().toString(36).slice(2)}.json`);
    writeFileSync(f, JSON.stringify({ seed }));
    return f;
  };
  // render() fails before it needs a browser or ffmpeg in every case here.
  const failure = async (args) => {
    try {
      await render(...args);
    } catch (e) {
      return e.message;
    }
    assert.fail('render() did not fail');
  };

  it('a --secret-file path that holds an earlier --secret-file value is `--secret-file #N`', async () => {
    const dir = mkdtempSync(join(TMP, 'cfg-'));
    const m = await failure([SAMPLE, join(dir, 'out'), { secretFiles: [keyFile(dir, SECRET), join(dir, `${SECRET}.json`)], env: {} }]);
    assert.equal(m, '--secret-file #2: cannot read: ENOENT');
  });

  it('a --secret-env error is raised after every value is loaded', async () => {
    const dir = mkdtempSync(join(TMP, 'cfg-'));
    const m = await failure([SAMPLE, join(dir, 'out'), { secretEnv: [SECRET], secretFiles: [keyFile(dir, SECRET)], env: {} }]);
    assert.equal(m, '--secret-env #1: the variable is unset or empty');
  });

  it('a transcript path that holds a configured value is `<argument 1>`', async () => {
    const dir = mkdtempSync(join(TMP, `t-${SECRET}-`));
    const bad = join(dir, 'bad.transcript.jsonl');
    writeFileSync(bad, '{"step":0,"type":"output","text":"Bearer abc123"}\n');
    const env = { S: SECRET };
    const m = await failure([bad, join(dir, 'out'), { secretEnv: ['S'], env }]);
    assert.match(m, /^<argument 1>:1: /);
    assert.ok(!m.includes(SECRET), m);
    const missing = await failure([join(dir, 'missing.jsonl'), join(dir, 'out'), { secretEnv: ['S'], env }]);
    assert.equal(missing, '<argument 1>: cannot read: ENOENT');
    // Without the secret: the readable path, as before.
    const plain = mkdtempSync(join(TMP, 'plain-'));
    writeFileSync(join(plain, 'bad.jsonl'), readFileSync(bad));
    assert.match(await failure([join(plain, 'bad.jsonl'), join(plain, 'out'), { env: {} }]), new RegExp(`^${join(plain, 'bad.jsonl').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}:1: `));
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

  it('a staged publication that cannot write names the --out directory escaped', async () => {
    const out = join(base, 'publish');
    await assert.rejects(
      publishStaged({ outDir: out, names: ['m.mp4'], produce: (staging) => writeFileSync(join(staging, 'no-such-dir', 'm.mp4'), 'x') }),
      (e) => {
        // produce()'s own error is the render's: it is thrown as it is.
        assert.equal(e.code, 'ENOENT');
        return true;
      },
    );
    // A publication step that fails is named by the directory, escaped.
    await assert.rejects(
      publishStaged({ outDir: out, names: ['m.mp4'], produce: () => {} }),
      (e) => e instanceof RenderError && e.message === `--out ${shownBase}/publish: cannot publish: ENOENT` && !raw(e.message),
    );
    assert.throws(() => R.precheckOutputs(join(base, 'a-file'), ['m.mp4']), (e) => e instanceof RenderError && e.message.startsWith(`--out ${shownBase}/a-file: m.mp4 cannot be checked (ENOTDIR)`));
  });

  it('the list of written files is escaped', () => {
    const files = [join(base, 'm.mp4'), join(base, 'm.vtt'), join(base, 'm.transcript.jsonl'), join(base, 'SHA256SUMS')];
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
    const body = source.slice(source.indexOf('async function renderStream('), source.indexOf('function optionsOf('));
    assert.match(body, /log\(`render: \$\{wroteLine\(\[\.\.\.paths, sums\]\)\}`\);/);
    const publish = source.slice(source.indexOf('export async function publishStaged('), source.indexOf('export function keepRawRecording('));
    assert.match(publish, /\n  makeOutDir\(outDir\);/);
    const outside = source.slice(0, source.indexOf('export function makeOutDir(')) + source.slice(source.indexOf('export function wroteLine('));
    assert.doesNotMatch(outside, /mkdirSync\(outDir/);
  });
});

// Chapters PR 3 (docs/proposals/demo-walkthroughs.md §6.4, §6.5, §6.11).
const SAMPLE_M1A = join(HERE, 'sample', 'm1a');
// No ffmpeg: a render that gets past its checks fails at the tools, so
// where it fails shows whether it validated first. (In this process the
// PATH of `env` is not the one spawnSync searches: FFMPEG is.)
const NO_TOOLS = { FFMPEG: '/nonexistent/ffmpeg' };
const NOT_FOUND = /^ffmpeg not found \(\/nonexistent\/ffmpeg\): /;
const rejection = async (promise) => {
  let error;
  await assert.rejects(promise, (e) => {
    error = e;
    return true;
  });
  return error;
};
// A copy of the sample milestone in a fresh directory: <parent>/m1a.
// `edit(dir)` changes it.
let copies = 0;
function sampleCopy(edit = () => {}, parentName = `ms-${++copies}`) {
  const dir = join(TMP, parentName, 'm1a');
  mkdirSync(dir, { recursive: true });
  for (const f of ['milestone.json', 'm1a-1.jsonl', 'm1a-2.jsonl']) writeFileSync(join(dir, f), readFileSync(join(SAMPLE_M1A, f)));
  edit(dir);
  return dir;
}
const cliRun = (args, env = {}) => spawnSync(process.execPath, [join(HERE, 'render.mjs'), ...args], { encoding: 'utf8', env: { PATH: '/nonexistent', ...env } });

describe('--commit and the opening caption (6.4)', () => {
  it('takes 7 to 12 lower-case hex digits, and nothing else', () => {
    for (const ok of ['abc1234', '0123456789ab', 'deadbeef']) assert.equal(R.openingText({ commit: ok }), `Demo walk-through at commit ${ok}`);
    for (const bad of ['abc123', '0123456789abc', 'ABC1234', 'abc123g', ' abc1234', 'abc1234\n', '', undefined, 1234567]) {
      assert.throws(() => R.openingText({ commit: bad }), (e) => e instanceof RenderError && /^--commit takes a short commit SHA, 7 to 12 lower-case hex digits/.test(e.message), String(bad));
    }
    assert.equal(R.COMMIT.source, '^[0-9a-f]{7,12}$');
  });

  it('names the milestone, or for a single transcript is the fixed text, never a path', () => {
    assert.equal(R.openingText({ milestone: 'M1a', commit: 'abc1234' }), 'M1a at commit abc1234');
    const odd = join(TMP, 'M9b at commit 0000000.transcript.jsonl');
    writeFileSync(odd, readFileSync(SAMPLE));
    assert.throws(() => prepareTranscript(odd, { commit: 'abc1234' }), /the output name taken from the file name is not plain/);
    const plain = join(TMP, 'M9b.transcript.jsonl');
    writeFileSync(plain, readFileSync(SAMPLE));
    assert.equal(prepareTranscript(plain, { commit: 'abc1234' }).played[0].text, 'Demo walk-through at commit abc1234');
  });

  it('the CLI refuses a bad --commit as a usage error, without echoing it', () => {
    for (const bad of ['abc123', '0123456789abc', 'ABC1234', 'zzzzzzzz', 'secretvalue-1234']) {
      const r = cliRun([SAMPLE, '--out', join(TMP, 'never-out'), '--commit', bad]);
      assert.equal(r.status, 2, bad);
      assert.ok(r.stderr.startsWith('render: --commit takes a short commit SHA, 7 to 12 lower-case hex digits (the value given is not shown)\nusage: '), r.stderr);
      assert.ok(!r.stderr.includes(bad), bad);
    }
    const twice = cliRun([SAMPLE, '--out', join(TMP, 'never-out'), '--commit', 'abc1234', '--commit', 'abc1234']);
    assert.equal(twice.status, 2);
    assert.match(twice.stderr, /^render: --commit is given twice\n/);
    assert.equal(existsSync(join(TMP, 'never-out')), false);
  });

  it('plays the opening before step 0, shifting no step, and publishes no opening record', () => {
    const p = prepareTranscript(SAMPLE, { commit: 'abc1234' });
    const records = recordsFromBytes(readFileSync(SAMPLE), SAMPLE);
    assert.deepEqual(p.played, [{ type: 'caption', text: 'Demo walk-through at commit abc1234' }, ...records]);
    assert.deepEqual(p.played.slice(1).map((r) => r.step), records.map((r) => r.step));
    assert.deepEqual(p.files.get('sample.transcript.jsonl'), readFileSync(SAMPLE));
    assert.equal(p.files.get('sample.vtt').toString(), toVtt(p.played));
    assert.match(p.files.get('sample.vtt').toString(), /^WEBVTT\n\nopening\n00:00:00\.000 --> 00:00:03\.000\nDemo walk-through at commit abc1234\n\nstep-0\n00:00:03\.000 --> /);
    // Without --commit there is no opening.
    assert.deepEqual(prepareTranscript(SAMPLE).played, records);
  });

  it('refuses an opening that fails a rule alone: a 10-digit commit is a Unix time', () => {
    assert.throws(
      () => prepareTranscript(SAMPLE, { commit: '1234567890' }),
      (e) => e instanceof RenderError && e.message === `${SAMPLE}: the opening caption (--commit): timestamp-like value (Unix time) in "text"`,
    );
    assert.doesNotThrow(() => prepareTranscript(SAMPLE, { commit: '1234567' }));
  });

  it('refuses an opening that holds a secret value, without printing it', () => {
    const env = { DEMO_X: 'deadbeef', PATH: '/nonexistent' };
    assert.throws(
      () => prepareTranscript(SAMPLE, { commit: 'deadbeef12', secretEnv: ['DEMO_X'], env }),
      (e) => e.message === `${SAMPLE}: the opening caption (--commit): the value of DEMO_X appears in the record`,
    );
    const r = cliRun([SAMPLE, '--out', join(TMP, 'never-out'), '--commit', 'deadbeef12', '--secret-env', 'DEMO_X'], { DEMO_X: 'deadbeef' });
    assert.equal(r.status, 1);
    assert.equal(r.stderr, `render: ${SAMPLE}: the opening caption (--commit): the value of DEMO_X appears in the record\n`);
    assert.ok(!r.stderr.includes('deadbeef12'));
  });

  it('refuses a value split over the opening and the first record (the pair window)', () => {
    // 12 hex digits of the commit and 90 at the start of step 0: 102, a
    // signature-sized run only once joined.
    const file = join(TMP, 'hexstart.transcript.jsonl');
    writeFileSync(file, `${JSON.stringify({ step: 0, type: 'output', text: 'a'.repeat(90) })}\n`);
    assert.doesNotThrow(() => prepareTranscript(file));
    assert.throws(
      () => prepareTranscript(file, { commit: '0123456789ab' }),
      (e) => e.message === `${file}: the opening caption (--commit): hex run of 96 or more digits (signature-sized) across the records on the opening caption - step 0 (texts joined)`,
    );
    // 7 digits and 88: 95, under the run.
    writeFileSync(file, `${JSON.stringify({ step: 0, type: 'output', text: 'a'.repeat(88) })}\n`);
    assert.doesNotThrow(() => prepareTranscript(file, { commit: '0123456' }));
    // The first record's allow marker carries over, as in every joined form.
    writeFileSync(file, `${JSON.stringify({ step: 0, type: 'output', text: 'a'.repeat(90), allow: 'hex-across-lines' })}\n`);
    assert.doesNotThrow(() => prepareTranscript(file, { commit: '0123456789ab' }));
  });

  it('checks the pair with a chapter as the first record (a milestone)', () => {
    // A --secret-env value over the end of the opening and the start of the
    // chapter, joined with a space.
    const env = { DEMO_X: 'ef M1a-1', PATH: '/nonexistent' };
    assert.doesNotThrow(() => R.prepareMilestone(SAMPLE_M1A, { secretEnv: ['DEMO_X'], env }));
    assert.throws(
      () => R.prepareMilestone(SAMPLE_M1A, { commit: 'abcd1234ef', secretEnv: ['DEMO_X'], env }),
      (e) => e.message === `${SAMPLE_M1A}: the opening caption (--commit): the value of DEMO_X across the records on the opening caption - step 0 (texts joined)`,
    );
  });

  it('checkOpening checks the opening alone and with the first record, as a two-record transcript', () => {
    assert.doesNotThrow(() => R.checkOpening('M1a at commit abc1234', { step: 0, type: 'chapter', text: 'M1a-1: A' }, { label: 'L' }));
    assert.doesNotThrow(() => R.checkOpening('M1a at commit abc1234', undefined, { label: 'L' }));
    assert.throws(() => R.checkOpening('Bearer abc1234', undefined, { label: 'L' }), (e) => e.message === 'L: the opening caption (--commit): Bearer credential in "text"');
    assert.throws(() => R.checkOpening('x\u2028y', undefined, { label: 'L' }), (e) => e.message === 'L: the opening caption (--commit): control or bidirectional character U+2028 in "text"');
  });

  it('validates the opening before any tool is looked for', async () => {
    const out = join(TMP, 'opening-out');
    const e = await rejection(render(SAMPLE, out, { commit: '1234567890', env: NO_TOOLS }));
    assert.match(e.message, /the opening caption \(--commit\): timestamp-like value/);
    const m = await rejection(R.renderMilestone(SAMPLE_M1A, out, { commit: '1234567890', env: NO_TOOLS }));
    assert.equal(m.message, `${SAMPLE_M1A}: the opening caption (--commit): timestamp-like value (Unix time) in "text"`);
    assert.equal(existsSync(out), false);
    // A good commit gets as far as the tools.
    assert.match((await rejection(render(SAMPLE, out, { commit: '1234567', env: NO_TOOLS }))).message, NOT_FOUND);
    assert.match((await rejection(R.renderMilestone(SAMPLE_M1A, out, { commit: '1234567', env: NO_TOOLS }))).message, NOT_FOUND);
  });
});

describe('the milestone render: checks and outputs (6.4, 6.5)', () => {
  const lines = (dir, f) => readFileSync(join(dir, f), 'utf8').trimEnd().split('\n').map((l) => JSON.parse(l));

  it('plays the joined stream after the opening, and publishes it without the opening', () => {
    const p = R.prepareMilestone(SAMPLE_M1A, { commit: 'abc1234' });
    assert.equal(p.name, 'm1a');
    assert.equal(p.label, SAMPLE_M1A);
    const one = lines(SAMPLE_M1A, 'm1a-1.jsonl');
    const two = lines(SAMPLE_M1A, 'm1a-2.jsonl');
    const joined = [...one, ...two.map((r) => ({ ...r, step: r.step + one.length }))];
    assert.deepEqual(p.played, [{ type: 'caption', text: 'M1a at commit abc1234' }, ...joined]);
    assert.deepEqual([...p.files.keys()], ['m1a.vtt', 'm1a.chapters.vtt', 'm1a.transcript.jsonl', 'm1a.milestone.json']);
    assert.equal(p.files.get('m1a.transcript.jsonl').toString(), joined.map((r) => `${JSON.stringify(r)}\n`).join(''));
    assert.deepEqual(p.files.get('m1a.milestone.json'), readFileSync(join(SAMPLE_M1A, 'milestone.json')));
    assert.equal(p.files.get('m1a.vtt').toString(), toVtt(p.played));
    assert.equal(p.files.get('m1a.chapters.vtt').toString(), toChaptersVtt(p.played));
    // Chapter 1 starts at 0 and covers the opening; chapter 2 at its record.
    assert.match(p.files.get('m1a.chapters.vtt').toString(), /^WEBVTT\n\nchapter-1\n00:00:00\.000 --> \d\d:\d\d:\d\d\.\d{3}\nM1a-1: SAMPLE first journey; key=value\n\nchapter-2\n/);
    assert.match(p.files.get('m1a.vtt').toString(), /^WEBVTT\n\nopening\n00:00:00\.000 --> 00:00:03\.000\nM1a at commit abc1234\n\nstep-1\n/);
    // Without --commit: the joined stream alone.
    assert.deepEqual(R.prepareMilestone(SAMPLE_M1A).played, joined);
  });

  it('publishes the manifest byte for byte, as checked, not re-serialized', () => {
    const pretty = '{\n  "milestone": "M1a",\n  "journeys": ["M1a-1", "M1a-2"]\n}\n';
    const dir = sampleCopy((d) => writeFileSync(join(d, 'milestone.json'), pretty));
    assert.equal(R.prepareMilestone(dir).files.get('m1a.milestone.json').toString(), pretty);
  });

  it('refuses a milestone that fails check-milestone, with its messages, before any tool', async () => {
    const dir = sampleCopy((d) => writeFileSync(join(d, 'notes.txt'), 'x'));
    const expected = `${dir}/<entry 4>: not listed in milestone.json: a milestone directory holds only its manifest and the files of the journeys it lists`;
    assert.throws(() => R.prepareMilestone(dir), (e) => e instanceof RenderError && e.message === expected);
    const out = join(TMP, 'bad-milestone-out');
    assert.equal((await rejection(R.renderMilestone(dir, out, { env: NO_TOOLS }))).message, expected);
    assert.equal(existsSync(out), false);
    // A bad manifest: its problems and the note that the joined checks were skipped.
    const bad = sampleCopy((d) => writeFileSync(join(d, 'milestone.json'), '{"milestone":"M1a"}'));
    assert.throws(() => R.prepareMilestone(bad), (e) => e.message === `${bad}/milestone.json: missing key "journeys"\n${bad}: the joined checks were not run: the manifest is missing or bad`);
    // A value split over two journeys (the joined stream's own check).
    const split = sampleCopy((d) => {
      writeFileSync(join(d, 'm1a-1.jsonl'), readFileSync(join(d, 'm1a-1.jsonl'), 'utf8').replace('"End of the first SAMPLE journey"', '"End of the first SAMPLE journey Bearer"'));
      writeFileSync(join(d, 'm1a-2.jsonl'), readFileSync(join(d, 'm1a-2.jsonl'), 'utf8').replace('M1a-2: SAMPLE second journey #2', 'M1a-2: abcd1234efgh5678 second journey #2'));
    });
    assert.throws(() => R.prepareMilestone(split), /m1a-2\.jsonl:1: Bearer credential across the records on m1a-1\.jsonl:5 - m1a-2\.jsonl:1 \(texts joined\)/);
  });

  it('names a directory that matches a secret value <argument N>, and never prints the value', async () => {
    const secret = 'parentsecret1234';
    const dir = sampleCopy((d) => writeFileSync(join(d, 'notes.txt'), 'x'), secret);
    const env = { DEMO_X: secret, PATH: '/nonexistent' };
    assert.throws(() => R.prepareMilestone(dir, { secretEnv: ['DEMO_X'], env }), (e) => !e.message.includes(secret) && e.message.startsWith('<argument 1>'));
    const good = sampleCopy(() => {}, `${secret}-good`);
    assert.throws(() => R.prepareMilestone(good, { secretEnv: ['DEMO_X'], env, commit: '1234567890', argument: 2 }), (e) => e.message === '<argument 3>: the opening caption (--commit): timestamp-like value (Unix time) in "text"');
    const r = cliRun(['--milestone', dir, good, '--out', join(TMP, 'never-out'), '--secret-env', 'DEMO_X'], { DEMO_X: secret });
    assert.equal(r.status, 1);
    assert.ok(!(r.stdout + r.stderr).includes(secret), r.stderr);
    assert.match(r.stderr, /\nrender: 2 of 2 milestone\(s\) failed: <argument 1>, <argument 2>\n$/);
    // Each directory's own messages carry its place: the second fails at
    // its opening caption (a Unix-time commit), named <argument 2>.
    const c = cliRun(['--milestone', dir, good, '--out', join(TMP, 'never-out'), '--secret-env', 'DEMO_X', '--commit', '1234567890'], { DEMO_X: secret });
    assert.equal(c.status, 1);
    assert.ok(!(c.stdout + c.stderr).includes(secret), c.stderr);
    assert.ok(c.stderr.split('\n').includes('render: <argument 2>: the opening caption (--commit): timestamp-like value (Unix time) in "text"'), c.stderr);
    // The bad directory second: checkMilestone names it by its own place.
    const swapped = cliRun(['--milestone', good, dir, '--out', join(TMP, 'never-out'), '--secret-env', 'DEMO_X'], { DEMO_X: secret });
    assert.equal(swapped.status, 1);
    assert.ok(!(swapped.stdout + swapped.stderr).includes(secret), swapped.stderr);
    const lines = swapped.stderr.split('\n');
    assert.ok(lines.includes('render: <argument 2>/<entry 4>: not listed in milestone.json: a milestone directory holds only its manifest and the files of the journeys it lists'), swapped.stderr);
    assert.equal(lines.at(-2), 'render: 2 of 2 milestone(s) failed: <argument 1>, <argument 2>');
  });

  it('renders every milestone, a failed one not stopping the next, and lists the failures', () => {
    const bad = sampleCopy((d) => writeFileSync(join(d, 'notes.txt'), 'x'));
    const out = join(TMP, 'never-out');
    const r = cliRun(['--milestone', bad, SAMPLE_M1A, '--out', out, '--commit', 'abc1234']);
    assert.equal(r.status, 1);
    const err = r.stderr.split('\n');
    assert.equal(err[0], `render: ${bad}/<entry 4>: not listed in milestone.json: a milestone directory holds only its manifest and the files of the journeys it lists`);
    // The second was checked in full and failed only at the tools.
    assert.ok(err.some((l) => l.startsWith('render: ffmpeg not found (ffmpeg)')), r.stderr);
    assert.equal(err.at(-2), `render: 2 of 2 milestone(s) failed: ${bad}, ${SAMPLE_M1A}`);
  });

  it('the CLI: --milestone needs a directory, one transcript only, --out required, option errors are usage errors', () => {
    const out = join(TMP, 'never-out');
    const usage = (args, message, env = {}) => {
      const r = cliRun(args, env);
      assert.equal(r.status, 2, args.join(' '));
      assert.ok(r.stderr.startsWith(`render: ${message}\nusage: node scripts/demo/render.mjs <transcript.jsonl> --out <dir>`), r.stderr);
    };
    usage(['--milestone', '--out', out], '--milestone needs a milestone directory (an empty list is refused, so a glob that matched nothing fails)');
    usage([SAMPLE, SAMPLE, '--out', out], `unexpected argument ${JSON.stringify(SAMPLE)}`);
    usage(['--milestone', SAMPLE_M1A], 'a milestone directory and --out are required');
    usage([SAMPLE, '--out', out, '--secret-env', 'DEMO_UNSET_VAR'], '--secret-env DEMO_UNSET_VAR: the variable is unset or empty');
    assert.equal(existsSync(out), false);
  });

  it('renders a single transcript with a chapter at step 0 (no longer refused)', async () => {
    const file = join(TMP, 'chaptered.transcript.jsonl');
    writeFileSync(file, '{"step":0,"type":"chapter","text":"M1a-1: A chapter"}\n{"step":1,"type":"caption","text":"x"}\n');
    assert.match((await rejection(render(file, join(TMP, 'never-out'), { env: NO_TOOLS }))).message, NOT_FOUND);
    // A stream with a chapter has a chapters VTT (6.6 compares it with the
    // mp4's chapters), a single transcript too; one with none has none.
    const p = prepareTranscript(file, { commit: 'abc1234' });
    assert.deepEqual([...p.files.keys()], ['chaptered.vtt', 'chaptered.chapters.vtt', 'chaptered.transcript.jsonl']);
    assert.equal(p.files.get('chaptered.chapters.vtt').toString(), toChaptersVtt(p.played));
    assert.match(p.files.get('chaptered.chapters.vtt').toString(), /^WEBVTT\n\nchapter-1\n00:00:00\.000 --> /);
    assert.deepEqual([...prepareTranscript(SAMPLE).files.keys()], ['sample.vtt', 'sample.transcript.jsonl']);
    assert.doesNotMatch(readFileSync(join(HERE, 'render.mjs'), 'utf8'), /refuseChapters/);
  });

  it('a single transcript needs a plain output name that matches no secret', async () => {
    for (const bad of ['has space.jsonl', '-dash.jsonl', '.jsonl', 'semi;colon.jsonl']) {
      const file = join(TMP, bad);
      writeFileSync(file, readFileSync(SAMPLE));
      const e = await rejection(render(file, join(TMP, 'never-out'), { env: NO_TOOLS }));
      assert.equal(e.message, `${file}: the output name taken from the file name is not plain (letters, digits, '.', '_' and '-', not first '.' or '-') or matches a secret rule or value: rename the file`, bad);
    }
    const file = join(TMP, 'namesecret99.jsonl');
    writeFileSync(file, readFileSync(SAMPLE));
    const env = { DEMO_X: 'namesecret99', PATH: '/nonexistent' };
    const e = await rejection(render(file, join(TMP, 'never-out'), { secretEnv: ['DEMO_X'], env }));
    assert.match(e.message, /^<argument 1>: the output name taken from the file name is not plain/);
    assert.ok(!e.message.includes('namesecret99'));
    assert.doesNotThrow(() => R.checkOutputName('sample', 'L', new Map()));
  });
});

describe('the mp4 chapters (6.5)', () => {
  it('escapes \\, =, ; and # in a title, and refuses a line break', () => {
    assert.equal(R.escapeFfmetadata('a\\b=c;d#e'), 'a\\\\b\\=c\\;d\\#e');
    assert.equal(R.escapeFfmetadata('M1a-1: plain'), 'M1a-1: plain');
    for (const bad of ['a\nb', 'a\rb']) assert.throws(() => R.escapeFfmetadata(bad), /a chapter title holds a line break/);
  });

  it('refuses a title that ends in a backslash: ffmpeg 6.1.1 joins the next line to it, escaped or not', () => {
    for (const bad of ['M1a-1: ends \\', 'M1a-1: two \\\\']) {
      assert.throws(() => R.escapeFfmetadata(bad), (e) => e instanceof RenderError && e.message === 'a chapter title ends in a backslash, which ffmpeg would join to the next line');
    }
    // A backslash anywhere else is escaped as before.
    assert.equal(R.escapeFfmetadata('a \\ b'), 'a \\\\ b');
    assert.equal(R.escapeFfmetadata('a \\ '), 'a \\\\ ');
    assert.equal(R.escapeFfmetadata('a \\#'), 'a \\\\\\#');
  });

  it('writes one [CHAPTER] per chapter in ms, chapter 1 from 0, and no global tag', () => {
    const { played } = R.prepareMilestone(SAMPLE_M1A, { commit: 'abc1234' });
    const cues = timing.chapterCues(played);
    assert.equal(
      R.chaptersMetadata(played),
      ';FFMETADATA1\n' +
        `[CHAPTER]\nTIMEBASE=1/1000\nSTART=0\nEND=${cues[0].endMs}\ntitle=M1a-1: SAMPLE first journey\\; key\\=value\n` +
        `[CHAPTER]\nTIMEBASE=1/1000\nSTART=${cues[1].startMs}\nEND=${timing.totalMs(timing.buildTimeline(played))}\ntitle=M1a-2: SAMPLE second journey \\#2, path a\\\\b\n`,
    );
    assert.equal(cues[1].startMs, cues[0].endMs);
    assert.equal(R.chaptersMetadata(recordsFromBytes(readFileSync(SAMPLE), SAMPLE)), ';FFMETADATA1\n');
  });

  it('encodes with the chapters as a second input: offset by the cut, -map_metadata 1 and -map_chapters 1', () => {
    const args = R.encodeArgs({ rawPath: 'raw.webm', metadata: 'chapters.ffmetadata', cutSeconds: 0.857, totalMs: 12340, out: 'm1a.mp4' });
    const at = (x, from = 0) => args.indexOf(x, from);
    const lastInput = args.lastIndexOf('-i');
    assert.deepEqual(args.slice(at('-i'), at('-i') + 2), ['-i', 'raw.webm']);
    assert.deepEqual(args.slice(lastInput - 4, lastInput + 2), ['-itsoffset', '0.857', '-f', 'ffmetadata', '-i', 'chapters.ffmetadata']);
    // The seek is an output option, after the last input, as in the probes.
    assert.deepEqual(args.slice(lastInput + 2, lastInput + 6), ['-ss', '0.857', '-t', '12.340']);
    assert.equal(args.filter((x) => x === '-ss').length, 1);
    // The global metadata and the chapters from the FFMETADATA1 file, and no
    // stream metadata at all (the recording's would reach the mp4's track).
    assert.deepEqual(args.slice(at('-map_metadata'), at('-map_metadata') + 6), ['-map_metadata', '1', '-map_metadata:s', '-1', '-map_chapters', '1']);
    assert.deepEqual(args.slice(at('-map'), at('-map') + 2), ['-map', '0:v:0']);
    assert.equal(args.filter((x) => x === '-1').length, 1);
    assert.ok(!args.includes('-y') && args.includes('-n'));
    assert.equal(args.at(-1), 'm1a.mp4');
    assert.deepEqual(args.slice(at('-movflags'), at('-movflags') + 2), ['-movflags', '+faststart']);
  });
});

describe('deadlines (6.5)', () => {
  it('kills an ffmpeg call past its timeout with SIGKILL, which a process cannot ignore', () => {
    // A child that ignores SIGTERM and would sleep 20 s.
    const stubborn = "process.on('SIGTERM', () => {}); setTimeout(() => {}, 20000);";
    const started = Date.now();
    assert.throws(
      () => R.run(process.execPath, ['-e', stubborn], 'ffmpeg encode', { timeoutMs: 300 }),
      (e) => e instanceof RenderError && e.message.startsWith('ffmpeg encode did not finish within 0.300 s and was killed (SIGKILL): '),
    );
    assert.ok(Date.now() - started < 10000, `took ${Date.now() - started} ms`);
    assert.equal(R.TOOL_TIMEOUT_MS, 120000);
    assert.equal(R.toolTimeoutMs(23400), 120000 + 4 * 23400);
  });

  it('every tool call goes through run(), and every call on the recording has the media timeout', () => {
    const source = readFileSync(join(HERE, 'render.mjs'), 'utf8');
    assert.equal(source.match(/spawnSync\(/g).length, 1, 'the one call, in run()');
    assert.match(source, /spawnSync\(cmd, args, \{ encoding, maxBuffer: 64 \* 1024 \* 1024, timeout: timeoutMs, killSignal: 'SIGKILL' \}\)/);
    assert.doesNotMatch(source.replace(/spawnSync\(cmd, /, ''), /(?<![.\w])(?:exec|execFile|spawn|fork)(?:Sync)?\(/);
    const body = source.slice(source.indexOf('async function renderStream('), source.indexOf('function optionsOf('));
    assert.match(body, /const mediaTimeoutMs = toolTimeoutMs\(totalMs\);/);
    assert.match(body, /probeDurationSeconds\(ffprobe, rawPath, mediaTimeoutMs\)/);
    assert.match(body, /ffmpegLeadInProbes\(ffmpeg, rawPath, mediaTimeoutMs\)/);
    assert.match(body, /'ffmpeg encode', \{ timeoutMs: mediaTimeoutMs \}/);
    const probes = source.slice(source.indexOf('export function ffmpegLeadInProbes('), source.indexOf('export function checkRecordingCovers('));
    assert.equal(probes.match(/timeoutMs \}/g).length, 2);
    assert.match(source.slice(source.indexOf('function probeDurationSeconds('), source.indexOf('function sha256(')), /'ffprobe', \{ timeoutMs \}\);/);
  });

  it('withDeadline settles like the promise when it is in time, and clears its timer', async () => {
    const timers = () => process.getActiveResourcesInfo().filter((x) => x === 'Timeout').length;
    const before = timers();
    let expired = false;
    assert.equal(await R.withDeadline(Promise.resolve(7), 5_000, () => (expired = true), 'late'), 7);
    await assert.rejects(R.withDeadline(Promise.reject(new Error('own')), 5_000, () => (expired = true), 'late'), /^Error: own$/);
    assert.equal(timers(), before, 'the timer was cleared');
    assert.equal(expired, false);
  });

  it('withDeadline rejects with its own error at the deadline, then closes: the closing error is not the one reported', async () => {
    let close;
    const closed = new Promise((resolve) => (close = resolve));
    // A playback that fails once the browser is closed, as page.evaluate does.
    const playback = closed.then(() => {
      throw new Error('Target page, context or browser has been closed');
    });
    let calls = 0;
    const e = await rejection(
      R.withDeadline(
        playback,
        20,
        () => {
          calls++;
          close();
          throw new Error('close failed too');
        },
        'the playback did not finish within 0.020 s',
      ),
    );
    assert.ok(e instanceof RenderError);
    assert.equal(e.message, 'the playback did not finish within 0.020 s');
    await assert.rejects(playback);
    assert.equal(calls, 1);
  });

  it('the playback is raced against the timeline plus 60 s, then the browser is closed', () => {
    const source = readFileSync(join(HERE, 'render.mjs'), 'utf8');
    assert.equal(R.PLAYBACK_SLACK_MS, 60000);
    const record = source.slice(source.indexOf('async function record('), source.indexOf('export const COMMIT'));
    assert.match(record, /const report = await withDeadline\(\n\s+playback,\n\s+deadlineMs,\n\s+\(\) => browser\.close\(\),\n/);
    const body = source.slice(source.indexOf('async function renderStream('), source.indexOf('function optionsOf('));
    assert.match(body, /record\(played, rawDir, \{ deadlineMs: playbackDeadlineMs \?\? totalMs \+ PLAYBACK_SLACK_MS, totalMs \}\)/);
    assert.match(body, /const totalMs = timing\.totalMs\(timeline\);/);
    assert.match(body, /const timeline = timing\.buildTimeline\(played\);/);
  });
});

describe('staged publication and SHA256SUMS (6.5)', () => {
  const NAMES = ['m1a.mp4', 'm1a.vtt', 'm1a.chapters.vtt', 'm1a.transcript.jsonl', 'm1a.milestone.json'];
  const content = (name) => `content of ${name}\n`;
  let dirs = 0;
  const outDir = () => join(TMP, `pub-${++dirs}`);
  // A produce() that stages every name, and records that it ran.
  const staged = (names = NAMES, extra = () => {}) => {
    const p = async (staging) => {
      p.ran = true;
      for (const n of names) writeFileSync(join(staging, n), content(n));
      await extra(staging);
      return 'produced';
    };
    p.ran = false;
    return p;
  };
  const line = (name, text = content(name)) => `${sha256(Buffer.from(text))}  ${name}\n`;
  const listing = (dir) => readdirSync(dir).sort();
  const failsWith = async (promise, re) => {
    const e = await rejection(promise);
    assert.ok(e instanceof RenderError, e.stack);
    assert.match(e.message, re);
    return e;
  };

  it('publishes every file and a sorted SHA256SUMS that sha256sum verifies, and leaves no staging directory', async () => {
    const out = outDir();
    const produce = staged();
    const r = await publishStaged({ outDir: out, names: NAMES, produce });
    assert.equal(r.produced, 'produced');
    assert.deepEqual(r.paths, NAMES.map((n) => join(out, n)));
    assert.deepEqual(listing(out), [...NAMES, 'SHA256SUMS'].sort());
    for (const n of NAMES) assert.equal(readFileSync(join(out, n), 'utf8'), content(n));
    assert.equal(readFileSync(r.sums, 'utf8'), [...NAMES].sort().map((n) => line(n)).join(''));
    const check = spawnSync('sha256sum', ['--strict', '-c', 'SHA256SUMS'], { cwd: out, encoding: 'utf8' });
    assert.equal(check.status, 0, check.stdout + check.stderr);
  });

  it('merges SHA256SUMS: the old lines kept as they are, the new ones sorted in; other files are not looked at', async () => {
    const out = outDir();
    mkdirSync(out);
    const other = ['m1b.mp4', 'm1b.vtt', 'a.mp4'];
    for (const n of other) writeFileSync(join(out, n), content(n));
    const old = ['a.mp4', 'm1b.mp4', 'm1b.vtt'].map((n) => line(n)).join('');
    writeFileSync(join(out, 'SHA256SUMS'), old);
    // Not looked at: a file SHA256SUMS does not list, and odd names.
    writeFileSync(join(out, 'notes .txt'), 'x');
    mkdirSync(join(out, '.staging-left-over'));
    await publishStaged({ outDir: out, names: NAMES, produce: staged() });
    const merged = readFileSync(join(out, 'SHA256SUMS'), 'utf8');
    assert.equal(merged, [...other, ...NAMES].sort().map((n) => line(n)).join(''));
    for (const l of old.split('\n').filter(Boolean)) assert.ok(merged.includes(`${l}\n`));
    assert.ok(existsSync(join(out, '.staging-left-over')));
    assert.equal(readdirSync(out).filter((n) => n.startsWith('.staging-')).length, 1, 'only the left-over staging directory');
  });

  it('refuses a re-render: every output name that exists, a dangling link included, and SHA256SUMS listing one', async () => {
    for (const name of NAMES) {
      const out = outDir();
      mkdirSync(out);
      writeFileSync(join(out, name), 'old');
      const produce = staged();
      await failsWith(publishStaged({ outDir: out, names: NAMES, produce }), new RegExp(`^--out .*: ${name.replace('.', '\\.')} already exists: a render never replaces a published file`));
      assert.equal(produce.ran, false, 'nothing rendered');
      assert.deepEqual(listing(out), [name], 'nothing created, no staging directory');
      assert.equal(readFileSync(join(out, name), 'utf8'), 'old');
    }
    const out = outDir();
    mkdirSync(out);
    symlinkSync(join(out, 'nowhere'), join(out, 'm1a.vtt'));
    await failsWith(publishStaged({ outDir: out, names: NAMES, produce: staged() }), /: m1a\.vtt already exists/);
    const listed = outDir();
    mkdirSync(listed);
    writeFileSync(join(listed, 'SHA256SUMS'), line('m1a.chapters.vtt'));
    await failsWith(publishStaged({ outDir: listed, names: NAMES, produce: staged() }), /: SHA256SUMS already lists m1a\.chapters\.vtt: a render never replaces/);
    // A second publication of the same names into one directory.
    const twice = outDir();
    await publishStaged({ outDir: twice, names: NAMES, produce: staged() });
    const sums = readFileSync(join(twice, 'SHA256SUMS'));
    await failsWith(publishStaged({ outDir: twice, names: NAMES, produce: staged() }), /m1a\.mp4 already exists; m1a\.vtt already exists; /);
    assert.deepEqual(readFileSync(join(twice, 'SHA256SUMS')), sums);
  });

  it('parses SHA256SUMS strictly, naming the bad line by its number only', async () => {
    const h = 'a'.repeat(64);
    const bad = [
      ['upper-case hex', `${'A'.repeat(64)}  x.mp4\n`, 1, 'is not'],
      ['63 digits', `${'a'.repeat(63)}  x.mp4\n`, 1, 'is not'],
      ['one space', `${h} x.mp4\n`, 1, 'is not'],
      ['binary-mode marker', `${h} *x.mp4\n`, 1, 'is not'],
      ['a tab', `${h}\tx.mp4\n`, 1, 'is not'],
      ['CRLF', `${h}  x.mp4\r\n`, 1, 'is not'],
      ['a blank line', `${h}  x.mp4\n\n`, 2, 'is not'],
      ['a trailing space', `${h}  x.mp4 \n`, 1, 'is not'],
      ['a name with a space', `${h}  x y.mp4\n`, 1, 'is not'],
      ['a name with a slash', `${h}  d/x.mp4\n`, 1, 'is not'],
      ['a leading dot', `${h}  .x\n`, 1, 'is not'],
      ['an escaped name', `\\${h}  x\\nmp4\n`, 1, 'is not'],
      ['a byte order mark', `\ufeff${h}  x.mp4\n`, 1, 'is not'],
      ['unsorted', `${h}  y.mp4\n${h}  x.mp4\n`, 2, 'the names are not sorted'],
      ['listed twice', `${h}  x.mp4\n${h}  x.mp4\n`, 2, 'the names are not sorted'],
    ];
    for (const [what, text, at, message] of bad) {
      const out = outDir();
      mkdirSync(out);
      writeFileSync(join(out, 'SHA256SUMS'), text);
      const produce = staged();
      const e = await failsWith(publishStaged({ outDir: out, names: NAMES, produce }), new RegExp(`^--out ${out}/SHA256SUMS: line ${at}${message === 'is not' ? ' is not "<64 lower-case hex digits>  <plain file name>"$' : `: ${message}`}`));
      assert.ok(!e.message.includes('x.mp4') && !e.message.includes(h), what);
      assert.equal(produce.ran, false, what);
      assert.equal(readFileSync(join(out, 'SHA256SUMS'), 'utf8'), text, what);
    }
    const nolf = outDir();
    mkdirSync(nolf);
    writeFileSync(join(nolf, 'SHA256SUMS'), `${h}  x.mp4`);
    await failsWith(publishStaged({ outDir: nolf, names: NAMES, produce: staged() }), /SHA256SUMS: no final line feed/);
    // Empty: no line, accepted.
    const empty = outDir();
    mkdirSync(empty);
    writeFileSync(join(empty, 'SHA256SUMS'), '');
    await publishStaged({ outDir: empty, names: ['m1a.mp4'], produce: staged(['m1a.mp4']) });
    assert.equal(readFileSync(join(empty, 'SHA256SUMS'), 'utf8'), line('m1a.mp4'));
    // A link or a directory in its place is not read.
    const linked = outDir();
    mkdirSync(linked);
    writeFileSync(join(linked, 'real'), '');
    symlinkSync(join(linked, 'real'), join(linked, 'SHA256SUMS'));
    await failsWith(publishStaged({ outDir: linked, names: NAMES, produce: staged() }), /SHA256SUMS: cannot read: ELOOP$/);
    const dir = outDir();
    mkdirSync(join(dir, 'SHA256SUMS'), { recursive: true });
    await failsWith(publishStaged({ outDir: dir, names: NAMES, produce: staged() }), /SHA256SUMS: cannot read: not a regular file$/);
    const big = outDir();
    mkdirSync(big);
    writeFileSync(join(big, 'SHA256SUMS'), Buffer.alloc(R.MAX_SUMS_BYTES + 1, 0x61));
    await failsWith(publishStaged({ outDir: big, names: NAMES, produce: staged() }), /SHA256SUMS: cannot read: too large$/);
  });

  it('a failed render publishes nothing and deletes its staging directory', async () => {
    const out = outDir();
    mkdirSync(out);
    writeFileSync(join(out, 'SHA256SUMS'), line('a.mp4'));
    let stagingSeen;
    const e = await rejection(
      publishStaged({
        outDir: out,
        names: NAMES,
        produce: staged(NAMES.slice(0, 2), (staging) => {
          stagingSeen = staging;
          throw new RenderError('the player threw: boom');
        }),
      }),
    );
    assert.equal(e.message, 'the player threw: boom', "produce()'s error is the render's");
    assert.ok(stagingSeen.startsWith(join(out, '.staging-')), 'staged inside the output directory');
    assert.equal(existsSync(stagingSeen), false);
    assert.deepEqual(listing(out), ['SHA256SUMS']);
    assert.equal(readFileSync(join(out, 'SHA256SUMS'), 'utf8'), line('a.mp4'));
    // A render that did not stage every file publishes nothing either.
    await failsWith(publishStaged({ outDir: out, names: NAMES, produce: staged(NAMES.slice(0, 4)) }), /: cannot publish: ENOENT$/);
    assert.deepEqual(listing(out), ['SHA256SUMS']);
  });

  it('a staged name that is not a regular file (a link) is refused, and nothing is published', async () => {
    const out = outDir();
    const e = await rejection(
      publishStaged({
        outDir: out,
        names: NAMES,
        produce: (staging) => {
          for (const n of NAMES.slice(1)) writeFileSync(join(staging, n), n);
          writeFileSync(join(TMP, 'link-target'), 'elsewhere');
          symlinkSync(join(TMP, 'link-target'), join(staging, NAMES[0]));
        },
      }),
    );
    assert.equal(e.message, `--out ${out}: the render staged ${NAMES[0]} as something other than a regular file`);
    assert.deepEqual(listing(out), []);
  });

  it('a name that appeared since the pre-check fails the publication, which is rolled back', async () => {
    const out = outDir();
    mkdirSync(out);
    writeFileSync(join(out, 'SHA256SUMS'), line('a.mp4'));
    // m1a.chapters.vtt (third) appears while rendering: the first two were
    // linked in by then, and are removed again.
    const produce = staged(NAMES, () => writeFileSync(join(out, 'm1a.chapters.vtt'), 'someone else'));
    await failsWith(publishStaged({ outDir: out, names: NAMES, produce }), /: m1a\.chapters\.vtt appeared since the pre-check: not replaced, nothing published$/);
    assert.deepEqual(listing(out), ['SHA256SUMS', 'm1a.chapters.vtt']);
    assert.equal(readFileSync(join(out, 'm1a.chapters.vtt'), 'utf8'), 'someone else');
    assert.equal(readFileSync(join(out, 'SHA256SUMS'), 'utf8'), line('a.mp4'));
  });

  it('a SHA256SUMS that changed since the pre-check fails the publication, which is rolled back', async () => {
    for (const [what, change, re] of [
      ['now lists an output', (out) => writeFileSync(join(out, 'SHA256SUMS'), line('m1a.vtt')), /: SHA256SUMS lists m1a\.vtt since the pre-check: nothing published$/],
      ['now malformed', (out) => writeFileSync(join(out, 'SHA256SUMS'), 'junk\n'), /SHA256SUMS: line 1 is not /],
      ['now a directory', (out) => mkdirSync(join(out, 'SHA256SUMS')), /SHA256SUMS: cannot read: not a regular file$/],
    ]) {
      const out = outDir();
      mkdirSync(out);
      let after;
      await failsWith(
        publishStaged({
          outDir: out,
          names: NAMES,
          produce: staged(),
          hooks: {
            beforeSums: () => {
              // Every file is linked in by now.
              assert.deepEqual(listing(out).filter((n) => !n.startsWith('.')), [...NAMES].sort());
              change(out);
              after = listing(out).filter((n) => n === 'SHA256SUMS');
            },
          },
        }),
        re,
      );
      assert.deepEqual(listing(out), after, `${what}: the outputs removed again, SHA256SUMS left as it was`);
    }
  });

  it('writes SHA256SUMS only through a temporary file and a rename, after every file is in', () => {
    const source = readFileSync(join(HERE, 'render.mjs'), 'utf8');
    const publish = source.slice(source.indexOf('export async function publishStaged('), source.indexOf('export function keepRawRecording('));
    assert.match(publish, /const temporary = join\(staging, SUMS\);\n\s+writeFileSync\(temporary, merged\.map/);
    assert.match(publish, /renameSync\(temporary, join\(outDir, SUMS\)\);/);
    assert.equal(source.match(/writeFileSync\(/g).length, 3, 'the metadata, the staged files and the temporary SHA256SUMS, all in the staging directory');
    assert.doesNotMatch(source, /writeFileSync\(join\(outDir/);
    assert.ok(publish.indexOf('linkSync(join(staging, name), join(outDir, name))') < publish.indexOf('renameSync(temporary'));
    assert.doesNotMatch(source, /copyFileSync|renameSync\(join\(staging, name\)/);
  });
});

describe('run() with a buffer encoding', () => {
  it('reports a failing command with its stderr tail as text', () => {
    const script = `process.stderr.write('boom line\\nlast line'); process.exit(3)`;
    assert.throws(() => R.run(process.execPath, ['-e', script], 'tool', { encoding: 'buffer' }), (e) => {
      assert.ok(e instanceof RenderError);
      assert.ok(e.message.startsWith('tool failed (exit 3): '), e.message);
      assert.ok(e.message.endsWith('\nboom line\nlast line'), JSON.stringify(e.message));
      return true;
    });
  });
});

describe('tool and browser failures are printed escaped (follow-up to #234)', () => {
  // Built from code points, so this file holds no invisible character.
  const ZWSP = String.fromCodePoint(0x200b);
  const raw = (s) => s.includes(ZWSP);
  const tools = join(TMP, `tools${ZWSP}x`);
  const shownTools = join(TMP, 'tools<U+200B>x');
  mkdirSync(join(tools, 'x264'), { recursive: true });
  // A fake ffmpeg and ffprobe: every call succeeds; -encoders lists
  // libx264 only for the one in x264/.
  const fake = (path, encoders) => {
    writeFileSync(path, `#!/bin/sh\nfor a in "$@"; do if [ "$a" = -encoders ]; then echo '${encoders}'; exit 0; fi; done\nexit 0\n`, { mode: 0o755 });
    return path;
  };
  const plain = fake(join(tools, 'ffmpeg'), ' V....D libx265              libx265 H.265');
  const x264 = fake(join(tools, 'x264', 'ffmpeg'), ' V....D libx264              libx264 H.264');
  const toolEnv = { FFMPEG: x264, FFPROBE: x264 };
  // render() in a child, with `playwright` replaced by a module hook (so
  // neither the package nor a browser is needed): `load` fails the import,
  // `launch` gives a chromium whose launch fails. Prints the error's
  // message as JSON, unescaped by any caller.
  const driver = join(TMP, 'fake-playwright-driver.mjs');
  const fakeModule = 'export const chromium = { launch: async () => { throw new Error(`cannot start${String.fromCodePoint(0x200b)}here\\nsecond line`); } };';
  writeFileSync(
    driver,
    [
      "import { registerHooks } from 'node:module';",
      "import { pathToFileURL } from 'node:url';",
      'registerHooks({',
      '  resolve(specifier, context, next) {',
      "    if (specifier !== 'playwright') return next(specifier, context);",
      "    if (process.env.FAKE_PLAYWRIGHT === 'load') throw new Error(`no playwright${String.fromCodePoint(0x200b)}here`);",
      `    return { url: 'data:text/javascript,' + encodeURIComponent(${JSON.stringify(fakeModule)}), shortCircuit: true };`,
      '  },',
      '});',
      'const { render } = await import(pathToFileURL(process.argv[2]).href);',
      'try {',
      '  await render(process.argv[3], process.argv[4], { env: process.env, log: () => {}, warn: () => {} });',
      "  console.log('rendered');",
      '} catch (e) {',
      '  process.stdout.write(JSON.stringify(e.message));',
      '}',
      '',
    ].join('\n'),
  );
  const renderInChild = (mode) => {
    const r = spawnSync(process.execPath, [driver, join(HERE, 'render.mjs'), SAMPLE, mkdtempSync(join(TMP, 'pw-out-'))], {
      encoding: 'utf8',
      env: { PATH: process.env.PATH, ...toolEnv, FAKE_PLAYWRIGHT: mode },
    });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  };

  it('an ffmpeg with no libx264 is named escaped', () => {
    assert.throws(
      () => R.requireTools({ FFMPEG: plain, FFPROBE: plain }),
      (e) => e instanceof RenderError && e.message === `ffmpeg (${shownTools}/ffmpeg) has no libx264 encoder` && !raw(e.message),
    );
    // The fake with libx264 passes.
    assert.deepEqual(R.requireTools(toolEnv), { ffmpeg: x264, ffprobe: x264 });
  });

  it('a playwright that cannot be loaded is reported escaped', () => {
    const m = renderInChild('load');
    assert.equal(m, 'cannot load playwright (no playwright<U+200B>here): run npm ci --ignore-scripts in scripts/demo');
  });

  it('a Chromium that cannot be launched is reported escaped, first line only', () => {
    const m = renderInChild('launch');
    assert.equal(m, 'cannot launch Chromium for Playwright: cannot start<U+200B>here\ninstall it with: npx playwright install --with-deps chromium (in scripts/demo)');
  });

  // main() prints any failure line by line escaped: here a raw file system
  // error, whose message holds the missing TMPDIR, so no layer below escaped it.
  const missingTmp = join(TMP, `no-tmp${ZWSP}y`);
  const shownTmp = join(TMP, 'no-tmp<U+200B>y');
  const cli = (args) =>
    spawnSync(process.execPath, [join(HERE, 'render.mjs'), ...args], { encoding: 'utf8', env: { PATH: process.env.PATH, ...toolEnv, TMPDIR: missingTmp } });

  it('the CLI prints a single render failure escaped', () => {
    const out = join(TMP, 'cli-single-out');
    const r = cli([SAMPLE, '--out', out]);
    assert.equal(r.status, 1);
    assert.equal(r.stderr, `render: ENOENT: no such file or directory, mkdtemp '${shownTmp}/skyoauth-demo-raw-XXXXXX'\n`);
    assert.ok(!raw(r.stdout + r.stderr));
  });

  it('the CLI prints a failed milestone escaped, and still lists it at the end', () => {
    const dir = join(HERE, 'sample', 'm1a');
    const r = cli(['--milestone', dir, '--out', join(TMP, 'cli-ms-out')]);
    assert.equal(r.status, 1);
    assert.equal(r.stderr, `render: ENOENT: no such file or directory, mkdtemp '${shownTmp}/skyoauth-demo-raw-XXXXXX'\nrender: 1 of 1 milestone(s) failed: ${dir}\n`);
    assert.ok(!raw(r.stdout + r.stderr));
  });
});

describe('the mp4 chapters are checked after every encode (6.6)', () => {
  const { played } = R.prepareMilestone(SAMPLE_M1A, { commit: 'abc1234' });
  const cues = timing.chapterCues(played);
  // A fake ffprobe that prints `probe` as JSON, whatever it is asked.
  let fakes = 0;
  const fakeProbe = (probe) => {
    const dir = mkdtempSync(join(TMP, 'probe-'));
    const json = join(dir, `chapters-${++fakes}.json`);
    writeFileSync(json, typeof probe === 'string' ? probe : JSON.stringify(probe));
    const bin = join(dir, 'ffprobe');
    writeFileSync(bin, `#!/bin/sh\ncat '${json}'\n`, { mode: 0o755 });
    return bin;
  };
  const asProbed = (list) => ({
    chapters: list.map((c, i) => ({ id: i, time_base: '1/1000', start: c.startMs, start_time: (c.startMs / 1000).toFixed(6), end: c.endMs, end_time: (c.endMs / 1000).toFixed(6), tags: { title: c.text } })),
  });
  const check = (probe, stream = played) => () => R.checkMp4Chapters(fakeProbe(probe), 'm1a.mp4', stream);
  const refused = (probe, detail, stream) =>
    assert.throws(check(probe, stream), (e) => e instanceof RenderError && e.message === `the mp4 chapters differ from the timeline's: ${detail}`, detail);

  it('passes when ffprobe reports exactly the chapter cues, in ms, titles included', () => {
    assert.equal(cues.length, 2);
    assert.doesNotThrow(check(asProbed(cues)));
    // The same times in another time base.
    const micro = asProbed(cues);
    for (const c of micro.chapters) Object.assign(c, { time_base: '1/1000000', start: c.start * 1000, end: c.end * 1000 });
    assert.doesNotThrow(check(micro));
    // No chapter in the stream, none in the mp4.
    assert.doesNotThrow(check({ chapters: [] }, recordsFromBytes(readFileSync(SAMPLE), SAMPLE)));
  });

  it('fails on a shifted, cut short, dropped, extra or retitled chapter, naming no title', () => {
    const shifted = cues.map((c, i) => (i === 1 ? { ...c, startMs: c.startMs - 840 } : c));
    refused(asProbed(shifted), `chapter 2 starts at ${cues[1].startMs - 840} ms, not ${cues[1].startMs} ms`);
    const short = cues.map((c, i) => (i === 1 ? { ...c, endMs: c.endMs - 1 } : c));
    refused(asProbed(short), `chapter 2 ends at ${cues[1].endMs - 1} ms, not ${cues[1].endMs} ms`);
    refused(asProbed(cues.slice(1)), 'the mp4 has 1 chapter(s), the timeline 2');
    refused(asProbed([...cues, cues[1]]), 'the mp4 has 3 chapter(s), the timeline 2');
    refused({ chapters: [] }, 'the mp4 has 0 chapter(s), the timeline 2');
    // ffmpeg's continuation quirk: the first title lost, the second with a
    // line feed after it.
    refused(asProbed(cues.map((c, i) => (i === 1 ? { ...c, text: `${c.text}\n` } : c))), 'chapter 2 has another title');
    const untitled = asProbed(cues);
    delete untitled.chapters[0].tags;
    refused(untitled, 'chapter 1 has another title');
    refused(asProbed(cues), 'the mp4 has 2 chapter(s), the timeline 0', recordsFromBytes(readFileSync(SAMPLE), SAMPLE));
  });

  it('fails on a time that is not a whole millisecond, or an unreadable report', () => {
    const odd = asProbed(cues);
    Object.assign(odd.chapters[1], { time_base: '1/1000000', start: cues[1].startMs * 1000 + 1, end: cues[1].endMs * 1000 });
    refused(odd, `chapter 2 starts at ${cues[1].startMs + 0.001} ms, not ${cues[1].startMs} ms`);
    const bad = asProbed(cues);
    bad.chapters[0].time_base = 'x';
    refused(bad, 'chapter 1 starts at an unreadable time, not 0 ms; chapter 1 ends at an unreadable time, not ' + cues[0].endMs + ' ms');
    for (const text of ['not json', '{}', '{"chapters":{}}']) {
      assert.throws(check(text), (e) => e instanceof RenderError && e.message === 'ffprobe gave no chapter list for the mp4', text);
    }
  });

  it('runs ffprobe for the chapters only, with the media timeout, right after the encode', () => {
    const source = readFileSync(join(HERE, 'render.mjs'), 'utf8');
    const fn = source.slice(source.indexOf('export function checkMp4Chapters('), source.indexOf('export function', source.indexOf('export function checkMp4Chapters(') + 10));
    assert.match(fn, /run\(ffprobe, \['-v', 'error', '-show_chapters', '-of', 'json', mp4\], 'ffprobe', \{ timeoutMs \}\)/);
    assert.match(fn, /timing\.chapterCues\(played\)/);
    const body = source.slice(source.indexOf('async function renderStream('), source.indexOf('function optionsOf('));
    const encode = body.indexOf("'ffmpeg encode'");
    const checked = body.indexOf('checkMp4Chapters(ffprobe, join(staging, mp4), played, mediaTimeoutMs);');
    assert.ok(encode > 0 && checked > encode, 'checked after the encode');
    assert.ok(checked < body.indexOf('return { lead, leadInEstimateMs, drift };'), 'checked before anything is published');
  });
});

describe('a staging directory left by a killed render (signals are not handled)', () => {
  it('is ignored by the pre-check and the publication, and left as it is', async () => {
    const out = mkdtempSync(join(TMP, 'leftover-'));
    const left = join(out, '.staging-AbC123');
    mkdirSync(left);
    for (const n of ['m1a.mp4', 'm1a.vtt', 'SHA256SUMS']) writeFileSync(join(left, n), 'partial');
    const names = ['m1a.mp4', 'm1a.vtt'];
    await publishStaged({ outDir: out, names, produce: (staging) => names.forEach((n) => writeFileSync(join(staging, n), n)) });
    assert.deepEqual(readdirSync(out).sort(), ['.staging-AbC123', 'SHA256SUMS', 'm1a.mp4', 'm1a.vtt']);
    assert.deepEqual(readdirSync(left).sort(), ['SHA256SUMS', 'm1a.mp4', 'm1a.vtt']);
    assert.equal(readFileSync(join(out, 'SHA256SUMS'), 'utf8').split('\n').length, 3);
  });

  it('render.mjs installs no signal handler', () => {
    assert.doesNotMatch(readFileSync(join(HERE, 'render.mjs'), 'utf8'), /process\.(on|once)\(\s*'SIG/);
  });
});
