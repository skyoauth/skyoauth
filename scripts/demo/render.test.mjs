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
  publishFiles,
  refuseChapters,
  render,
} from './render.mjs';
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
    const body = source.slice(source.indexOf('export async function render('), source.indexOf('const USAGE'));
    assert.match(body, /\n    checkRecordingCovers\(\{ rawSeconds, cutSeconds: leadIn, totalMs \}\);\n/);
    const covers = source.slice(source.indexOf('export function checkRecordingCovers('), source.indexOf('function probeDurationSeconds('));
    assert.match(covers, /\+ RECORDING_FRAME_MS < totalMs/);
    assert.doesNotMatch(source.replace(/^\s*\/\/.*$/gm, ''), /\b0\.04\b/, 'no 0.04 literal in render.mjs code');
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

  it('finds the cut with ffmpeg probes that check the frame the encode starts from', () => {
    assert.match(body, /lead = detectLeadIn\(\{ estimateMs: leadInEstimateMs, \.\.\.ffmpegLeadInProbes\(ffmpeg, rawPath\) \}\);/);
    const probes = source.slice(source.indexOf('export function ffmpegLeadInProbes('), source.indexOf('export function checkRecordingCovers('));
    assert.match(probes, /frameAt: \(seconds\) =>/);
    // The same seek as the encode: -ss after -i, one spelling.
    assert.match(probes, /'-i', rawPath, '-ss', seekArg\(seconds\), '-frames:v', '1'/);
    assert.match(body, /\n        '-i', rawPath,\n        '-ss', seekArg\(leadIn\),\n/);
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
