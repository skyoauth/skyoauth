// End-to-end test of render.mjs: needs Chromium for Playwright, ffmpeg and
// ffprobe, and fails (never skips) when one is missing.
//   node --test scripts/demo/render.e2e.test.mjs
//
// It renders the sample transcript twice and checks the mp4 (ffprobe:
// 1280x720 H.264 yuv420p, 30 fps, no audio, faststart, duration of the
// timeline), that the first frame is the player (its title bar and its
// terminal) and not the black or blank lead-in, that the caption bar
// changes at each VTT cue boundary, the VTT, the checksums, and that both
// runs give the same transcript copy and VTT. Without the browser, it runs
// the lead-in cut on recordings generated with ffmpeg (lavfi), and checks
// the caption-change thresholds on synthetic caption bars.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  FPS,
  HEIGHT,
  LEAD_IN_FILTER,
  LEAD_IN_LATE_SLACK_MS,
  RECORDING_FPS,
  TERMINAL_MAX_GREY,
  TITLE_BAR_MIN_GREY,
  WIDTH,
  checkPlayerFrame,
  detectLeadIn,
  ffmpegLeadInProbes,
  leadInLine,
  parseBlackIntervals,
  render,
} from './render.mjs';
import timing from './timing.js';
import { readTranscript } from './transcript.mjs';
import { parseVtt, toVtt } from './vtt.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const SCRIPT = join(HERE, 'render.mjs');
const SAMPLE = join(HERE, 'sample', 'sample.transcript.jsonl');
const RECORDS = readTranscript(SAMPLE);
const TOTAL_MS = timing.totalMs(timing.buildTimeline(RECORDS));
const TMP = mkdtempSync(join(tmpdir(), 'demo-render-e2e-'));
after(() => rmSync(TMP, { recursive: true, force: true }));
const FFMPEG = process.env.FFMPEG || 'ffmpeg';
const FFPROBE = process.env.FFPROBE || 'ffprobe';
// One frame of the 25 fps recording plus one of the 30 fps output, rounded up.
const FRAME_SLACK_S = 0.1;

const sh = (cmd, args, opts = {}) => spawnSync(cmd, args, { maxBuffer: 256 * 1024 * 1024, ...opts });
const sha256 = (path) => createHash('sha256').update(readFileSync(path)).digest('hex');

// Grey pixels of the caption bar (y 610..720) of the frame at `seconds`.
function captionBar(mp4, seconds) {
  const r = sh(FFMPEG, ['-v', 'error', '-ss', seconds.toFixed(3), '-i', mp4, '-frames:v', '1', '-vf', 'crop=1280:110:0:610,format=gray', '-f', 'rawvideo', '-']);
  assert.equal(r.status, 0, String(r.stderr));
  assert.equal(r.stdout.length, 1280 * 110);
  return r.stdout;
}

function meanAbsDiff(a, b) {
  let sum = 0;
  for (let i = 0; i < a.length; i++) sum += Math.abs(a[i] - b[i]);
  return sum / a.length;
}

// Two caption bars are unchanged when their mean absolute difference is
// below CAPTION_UNCHANGED_BELOW, and changed when it is above
// CAPTION_CHANGED_ABOVE; the ranges are disjoint, and a difference between
// them is neither. A raw VP8 keyframe landing near a cue pulses the bar by
// a mean of 1.4-2.4 (unchanged); a real caption change measures 8.9-11.8.
const CAPTION_UNCHANGED_BELOW = 4;
const CAPTION_CHANGED_ABOVE = 6;
const captionUnchanged = (a, b) => meanAbsDiff(a, b) < CAPTION_UNCHANGED_BELOW;
const captionChanged = (a, b) => meanAbsDiff(a, b) > CAPTION_CHANGED_ABOVE;

// The first frame of `video` in 8-bit grey, WIDTH x HEIGHT.
function firstFrame(video) {
  const r = sh(FFMPEG, ['-v', 'error', '-i', video, '-frames:v', '1', '-vf', `scale=${WIDTH}:${HEIGHT},format=gray`, '-f', 'rawvideo', '-']);
  assert.equal(r.status, 0, String(r.stderr));
  return r.stdout;
}

// Top-level MP4 box types in file order.
function topLevelBoxes(path) {
  const buf = readFileSync(path);
  const boxes = [];
  for (let off = 0; off + 8 <= buf.length; ) {
    let size = buf.readUInt32BE(off);
    const type = buf.toString('latin1', off + 4, off + 8);
    if (size === 1) size = Number(buf.readBigUInt64BE(off + 8));
    else if (size === 0) size = buf.length - off;
    boxes.push(type);
    if (size < 8) break;
    off += size;
  }
  return boxes;
}

describe('render.mjs end to end', () => {
  let first;
  let second;
  // Each render's lead-in line (cut, page-clock estimate, delta), printed
  // as a diagnostic so a run's log keeps them.
  const leadInLines = [];
  // Each render's summary line, with its black interval (whether it starts
  // at 0 or later, when the frame before it is checked too).
  const summaryLines = [];
  const keepLeadIn = (line) => {
    if (line.startsWith('render: lead-in cut ')) leadInLines.push(line);
    if (/^render: .* lead-in black /.test(line)) summaryLines.push(line);
  };
  const outA = join(TMP, 'a');
  const outB = join(TMP, 'b');

  before(async () => {
    // Preconditions are assertions: a missing tool fails the suite.
    for (const tool of [FFMPEG, FFPROBE]) {
      const r = sh(tool, ['-version']);
      assert.ok(!r.error && r.status === 0, `${tool} is required for this test and was not found (install ffmpeg)`);
    }
    const { chromium } = await import('playwright');
    const browser = await chromium.launch().catch((e) => {
      assert.fail(`Chromium for Playwright is required for this test and did not launch (npx playwright install --with-deps chromium): ${e.message.split('\n')[0]}`);
    });
    await browser.close();
    first = await render(SAMPLE, outA, { log: keepLeadIn });
    second = await render(SAMPLE, outB, { log: keepLeadIn });
  });

  it('writes the mp4, the VTT, the transcript copy and SHA256SUMS', () => {
    for (const f of ['sample.mp4', 'sample.vtt', 'sample.transcript.jsonl', 'SHA256SUMS']) assert.ok(existsSync(join(outA, f)), f);
    assert.deepEqual(first.mp4, join(outA, 'sample.mp4'));
  });

  it('encodes 1280x720 H.264 yuv420p at a fixed 30 fps, no audio, for the length of the timeline', () => {
    const r = sh(FFPROBE, ['-v', 'error', '-show_streams', '-show_format', '-of', 'json', first.mp4], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    const probe = JSON.parse(r.stdout);
    assert.equal(probe.streams.length, 1, 'one stream, no audio');
    const [v] = probe.streams;
    assert.equal(v.codec_type, 'video');
    assert.equal(v.codec_name, 'h264');
    assert.equal(v.width, WIDTH);
    assert.equal(v.height, HEIGHT);
    assert.equal(v.pix_fmt, 'yuv420p');
    assert.equal(v.r_frame_rate, `${FPS}/1`);
    assert.equal(v.avg_frame_rate, `${FPS}/1`);
    const duration = Number(probe.format.duration);
    assert.ok(Math.abs(duration - TOTAL_MS / 1000) <= FRAME_SLACK_S, `duration ${duration} s, timeline ${TOTAL_MS / 1000} s`);
  });

  it('puts the moov box before mdat (faststart)', () => {
    const boxes = topLevelBoxes(first.mp4);
    assert.ok(boxes.includes('moov') && boxes.includes('mdat'), boxes.join(','));
    assert.ok(boxes.indexOf('moov') < boxes.indexOf('mdat'), boxes.join(','));
  });

  it('cuts the lead-in: the first frame already shows the player and the first caption', (t) => {
    for (const line of [...leadInLines, ...summaryLines]) t.diagnostic(line);
    // The cut exists and is within the page clock's late bound (render()
    // enforces it). No minimum and no early-side bound: a recording whose
    // first frame comes late holds less than LEAD_IN_MS of black and its
    // cut is still t0, and the estimate runs late by the start-up time,
    // which load makes as long as it likes. Frame 0 (below) and the caption
    // changes at the cues check where the cut is.
    for (const r of [first, second]) {
      assert.ok(Number.isFinite(r.leadInSeconds) && r.leadInSeconds > 0, `lead-in cut ${r.leadInSeconds}`);
      assert.ok(r.leadInDeltaMs <= LEAD_IN_LATE_SLACK_MS, `delta ${r.leadInDeltaMs} ms`);
      // render() checked the raw frame at the cut: the player's light title
      // bar over its dark terminal.
      t.diagnostic(`frame at the cut: title bar mean grey ${r.leadInFrame.titleBar.toFixed(1)}, terminal ${r.leadInFrame.terminal.toFixed(1)}`);
      assert.ok(r.leadInFrame.titleBar >= TITLE_BAR_MIN_GREY && r.leadInFrame.terminal <= TERMINAL_MAX_GREY, JSON.stringify(r.leadInFrame));
    }
    // Frame 0 of each mp4 shows both regions too.
    for (const r of [first, second]) {
      const frame0 = checkPlayerFrame(firstFrame(r.mp4));
      assert.deepEqual(frame0.problems, [], `frame 0 of ${r.mp4} is not the player`);
    }
    const bar = captionBar(first.mp4, 0);
    assert.ok(bar.some((p) => p > 200), 'no caption text in frame 0');
  });

  it('logs the lead-in cut, page-clock estimate and delta of each render, once', () => {
    assert.deepEqual(
      leadInLines,
      [first, second].map((r) => `render: ${leadInLine({ cutSeconds: r.leadInSeconds, deltaMs: r.leadInDeltaMs }, r.leadInEstimateMs)}`),
    );
  });

  it('changes the caption bar at each VTT cue boundary and not between them', () => {
    const cues = parseVtt(readFileSync(first.vtt, 'utf8'));
    for (const cue of cues.slice(1)) {
      const b = cue.startMs / 1000;
      const beforeA = captionBar(first.mp4, b - 0.5);
      const beforeB = captionBar(first.mp4, b - 0.15);
      const after = captionBar(first.mp4, b + 0.15);
      assert.ok(captionUnchanged(beforeA, beforeB), `caption bar changed before the cue at ${b} s (mean diff ${meanAbsDiff(beforeA, beforeB).toFixed(2)})`);
      assert.ok(captionChanged(beforeB, after), `caption bar did not change across the cue at ${b} s (mean diff ${meanAbsDiff(beforeB, after).toFixed(2)})`);
    }
  });

  it('writes one VTT cue per caption, timed by timing.js', () => {
    const vtt = readFileSync(first.vtt, 'utf8');
    assert.equal(vtt, toVtt(RECORDS));
    assert.equal(parseVtt(vtt).length, RECORDS.filter((r) => r.type === 'caption').length);
    assert.equal(first.captions, 3);
  });

  it('writes SHA256SUMS that verify', () => {
    const lines = readFileSync(first.sums, 'utf8').trimEnd().split('\n');
    assert.deepEqual(
      lines.map((l) => l.split('  ')[1]),
      ['sample.mp4', 'sample.transcript.jsonl', 'sample.vtt'],
    );
    for (const l of lines) {
      const [hash, name] = l.split('  ');
      assert.equal(hash, sha256(join(outA, name)), name);
    }
  });

  it('gives an identical transcript copy and VTT on a rerun (the mp4 is not compared)', () => {
    assert.equal(sha256(second.transcript), sha256(first.transcript));
    assert.equal(sha256(first.transcript), sha256(SAMPLE));
    assert.equal(sha256(second.vtt), sha256(first.vtt));
  });
});

describe('the lead-in cut of generated recordings (ffmpeg only, no browser)', () => {
  // lavfi sources for a 25 fps WIDTH x HEIGHT segment of `seconds`: black,
  // a blank white page, a blank dark page (the terminal colour, no title
  // bar) and the player (title bar, terminal, caption bar; player.html's
  // colours).
  const size = `s=${WIDTH}x${HEIGHT}:r=${RECORDING_FPS}`;
  const segment = {
    black: (d) => `color=c=black:${size}:d=${d}`,
    white: (d) => `color=c=white:${size}:d=${d}`,
    strip: (d) => `color=c=black:${size}:d=${d},drawbox=x=0:y=0:w=${WIDTH}:h=36:color=0xd0d7de:t=fill`,
    dark: (d) => `color=c=0x161b22:${size}:d=${d}`,
    player: (d) =>
      `color=c=0x161b22:${size}:d=${d},drawbox=x=0:y=0:w=${WIDTH}:h=36:color=0xd0d7de:t=fill,drawbox=x=0:y=${HEIGHT - 112}:w=${WIDTH}:h=112:color=0x0b0e13:t=fill`,
  };
  // Writes the segments, in order, as a VP8 webm like Playwright's.
  const clip = (name, ...parts) => {
    const path = join(TMP, `${name}.webm`);
    const inputs = parts.flatMap(([kind, d]) => ['-f', 'lavfi', '-i', segment[kind](d)]);
    const concat = `${parts.map((_, i) => `[${i}:v]`).join('')}concat=n=${parts.length}:v=1:a=0,format=yuv420p[v]`;
    const r = sh(FFMPEG, ['-v', 'error', '-y', ...inputs, '-filter_complex', concat, '-map', '[v]', '-c:v', 'libvpx', '-deadline', 'realtime', '-cpu-used', '8', '-b:v', '1M', '-qmin', '0', '-qmax', '50', '-crf', '8', path], { encoding: 'utf8' });
    assert.equal(r.status, 0, `${FFMPEG} could not write the ${name} clip (needs lavfi and libvpx): ${r.stderr}`);
    return path;
  };
  // detectLeadIn on the clip; `seeks` collects the times frameAt() was asked for.
  const leadIn = (path, seeks = [], estimateMs = 905) => {
    const probes = ffmpegLeadInProbes(FFMPEG, path);
    return detectLeadIn({
      estimateMs,
      detect: probes.detect,
      frameAt: (seconds) => {
        seeks.push(seconds);
        return probes.frameAt(seconds);
      },
    });
  };
  const blackIn = (path) => parseBlackIntervals(ffmpegLeadInProbes(FFMPEG, path).detect(LEAD_IN_FILTER));
  const fails = (fn) => {
    let error;
    assert.throws(fn, (e) => {
      error = e;
      return true;
    });
    assert.equal(error.constructor.name, 'RenderError');
    return error.message;
  };

  it('cuts a black lead-in followed by the player at the first player frame', () => {
    const path = clip('lead-in-then-player', ['black', 0.84], ['player', 2]);
    const lead = leadIn(path);
    assert.equal(lead.cutSeconds, 0.84);
    assert.deepEqual(lead.frame.problems, []);
    assert.ok(lead.frame.titleBar > 200 && lead.frame.terminal < 40, JSON.stringify(lead.frame));
  });

  it("refuses the reviewer's case: one black frame, blank white until the player at 0.640 s", () => {
    const path = clip('black-frame-then-white', ['black', 0.04], ['white', 0.6], ['player', 2]);
    // One black interval, 0-0.040 s, well inside the late bound: the clock
    // alone accepts a 0.040 s cut, 600 ms early.
    const { detect } = ffmpegLeadInProbes(FFMPEG, path);
    assert.deepEqual(parseBlackIntervals(detect(LEAD_IN_FILTER)), [{ start: 0, end: 0.04 }]);
    assert.match(
      fails(() => leadIn(path)),
      /^lead-in cut 0\.040 s does not show the player: the frame at the cut has no dark terminal \(rows 36-607 mean grey 2\d\d\.\d, at most 100 allowed\); .*delta -865 ms; black interval 0\.000-0\.040 s$/,
    );
  });

  it('refuses one black frame followed by a blank dark page: no title bar', () => {
    const path = clip('black-frame-then-dark', ['black', 0.04], ['dark', 0.6], ['player', 2]);
    const { detect } = ffmpegLeadInProbes(FFMPEG, path);
    assert.deepEqual(parseBlackIntervals(detect(LEAD_IN_FILTER)), [{ start: 0, end: 0.04 }]);
    assert.match(fails(() => leadIn(path)), /^lead-in cut 0\.040 s does not show the player: the frame at the cut has no light title bar \(rows 0-35 mean grey \d+\.\d, at least 150 needed\); /);
  });

  it('refuses one black frame followed by a light strip over black: no terminal background', () => {
    const path = clip('black-frame-then-strip', ['black', 0.04], ['strip', 0.6], ['player', 2]);
    assert.deepEqual(blackIn(path), [{ start: 0, end: 0.04 }]);
    assert.match(fails(() => leadIn(path)), /^lead-in cut 0\.040 s does not show the player: the frame at the cut has no terminal background \(rows 36-607 mean grey \d\.\d, at least 10 needed\); /);
  });

  it('refuses a blackout after the player: player 0-0.16 s, black 0.16-0.24 s', () => {
    const path = clip('player-then-blackout', ['player', 0.16], ['black', 0.08], ['player', 2]);
    assert.deepEqual(blackIn(path), [{ start: 0.16, end: 0.24 }]);
    const seeks = [];
    assert.match(
      fails(() => leadIn(path, seeks)),
      /^lead-in cut 0\.240 s: the player was visible at the start of the recording \(a blackout, not the lead-in\): the frame at 0\.000 s shows the player .*delta -665 ms; black interval 0\.160-0\.240 s$/,
    );
    assert.deepEqual(seeks, [0.24, 0]);
  });

  it('refuses a blackout after the player with a blank frame between them, by frame 0', () => {
    const path = clip('player-blank-blackout', ['player', 0.08], ['white', 0.08], ['black', 0.08], ['player', 2]);
    assert.deepEqual(blackIn(path), [{ start: 0.16, end: 0.24 }]);
    const seeks = [];
    assert.match(fails(() => leadIn(path, seeks)), /^lead-in cut 0\.240 s: the player was visible at the start of the recording \(a blackout, not the lead-in\): /);
    assert.deepEqual(seeks, [0.24, 0]);
  });

  it('refuses a blackout after the player: white, the player at 0.40 s, black 0.64-0.96 s', () => {
    const path = clip('white-player-blackout', ['white', 0.4], ['player', 0.24], ['black', 0.32], ['player', 2]);
    assert.deepEqual(blackIn(path), [{ start: 0.64, end: 0.96 }]);
    const seeks = [];
    assert.match(fails(() => leadIn(path, seeks)), /^lead-in cut 0\.960 s: the player was visible before the black interval \(a blackout, not the lead-in\): the frame at 0\.600 s, .*delta 55 ms; /);
    assert.deepEqual(seeks, [0.96, 0, 0.6]);
  });

  it('accepts a lead-in after a blank start-up page: white, black 0.20-0.84 s, then the player', () => {
    const path = clip('white-then-lead-in', ['white', 0.2], ['black', 0.64], ['player', 2]);
    assert.deepEqual(blackIn(path), [{ start: 0.2, end: 0.84 }]);
    const seeks = [];
    assert.equal(leadIn(path, seeks).cutSeconds, 0.84);
    assert.deepEqual(seeks, [0.84, 0, 0.16]);
  });
});

describe('the caption-bar change thresholds (pure)', () => {
  // A caption bar (1280 x 110 grey): background 14, with light "text"
  // pixels (230) on every `step`-th pixel of rows 35..74 from column `from`
  // to `to`.
  const bar = (from, to, step = 3, shift = 0) => {
    const b = Buffer.alloc(1280 * 110, 14);
    for (let y = 35; y < 75; y++) for (let x = from; x < to; x += step) b[y * 1280 + x] = 230;
    return shift ? Buffer.from(b.map((p) => Math.min(255, p + shift))) : b;
  };

  it('the unchanged and changed ranges are disjoint', () => {
    assert.ok(CAPTION_UNCHANGED_BELOW < CAPTION_CHANGED_ABOVE);
  });

  it('a brightness pulse with no cue change is unchanged, and never a change', () => {
    // A keyframe pulse: the whole bar brighter by 1-2 grey levels (mean
    // 1.4-2.4 measured), or a lighter background at the text.
    const base = bar(200, 1000);
    for (const shift of [1, 2]) {
      const pulse = bar(200, 1000, 3, shift);
      assert.ok(captionUnchanged(base, pulse), `pulse of ${meanAbsDiff(base, pulse)}`);
      assert.ok(!captionChanged(base, pulse), `pulse of ${meanAbsDiff(base, pulse)} counted as a change`);
    }
    // A pulse at the old overlap (more than 3, less than 4) is no change
    // either: the old thresholds accepted it as both.
    const overlap = bar(200, 1000, 3, 0);
    for (let i = 0; i < overlap.length; i++) overlap[i] = Math.min(255, overlap[i] + (i % 2 ? 4 : 3));
    const d = meanAbsDiff(base, overlap);
    assert.ok(d > 3 && d < 4, `overlap pulse ${d}`);
    assert.ok(captionUnchanged(base, overlap) && !captionChanged(base, overlap));
  });

  it('a different caption is a change, and never unchanged', () => {
    // One caption's text, then another's elsewhere in the bar.
    const a = bar(300, 600, 4);
    const b = bar(640, 960, 4);
    const d = meanAbsDiff(a, b);
    assert.ok(d > 8 && d < 12, `caption change of ${d}, outside the measured 8.9-11.8`);
    assert.ok(captionChanged(a, b) && !captionUnchanged(a, b));
  });

  it('a difference between the ranges is neither', () => {
    const a = bar(200, 1000);
    const b = Buffer.from(a.map((p) => Math.min(255, p + 5)));
    assert.ok(Math.abs(meanAbsDiff(a, b) - 5) < 0.1);
    assert.ok(!captionUnchanged(a, b) && !captionChanged(a, b));
  });
});

describe('render.mjs failures', () => {
  // DEMO_KEEP_RAW is unset unless a test sets it: demo.yml sets it for the
  // whole e2e step, and these failures must not report on it by accident.
  const cli = (args, env = {}) => {
    const childEnv = { ...process.env };
    delete childEnv.DEMO_KEEP_RAW;
    return sh(process.execPath, [SCRIPT, ...args], { encoding: 'utf8', env: { ...childEnv, ...env } });
  };
  // An ffmpeg that passes render.mjs's tool checks and fails at blackdetect,
  // after the browser has written the raw recording: a real failed render.
  // Returns the environment to run the render with. The real ffmpeg's path
  // reaches the shell only as an argument ($1) and an environment variable,
  // never inside the script's source, so any path works.
  const failingFfmpeg = (ffmpeg = FFMPEG) => {
    const real = sh('sh', ['-c', 'command -v -- "$1"', 'sh', ffmpeg], { encoding: 'utf8' }).stdout.trim();
    assert.ok(real, 'ffmpeg not found');
    const fake = join(TMP, 'ffmpeg-fails-at-blackdetect');
    writeFileSync(fake, '#!/bin/sh\ncase "$*" in *blackdetect*) echo "fake ffmpeg: no blackdetect" >&2; exit 1;; esac\nexec "$DEMO_TEST_REAL_FFMPEG" "$@"\n', { mode: 0o755 });
    return { FFMPEG: fake, DEMO_TEST_REAL_FFMPEG: real };
  };
  // A one-caption transcript: a few seconds of recording.
  const short = () => {
    const path = join(TMP, 'short.transcript.jsonl');
    writeFileSync(path, '{"step":0,"type":"caption","text":"SAMPLE: a failed render"}\n');
    return path;
  };
  const re = (s) => new RegExp(s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));

  it('the failing ffmpeg works from a path with a space and quotes in it', () => {
    const real = sh('sh', ['-c', 'command -v -- "$1"', 'sh', FFMPEG], { encoding: 'utf8' }).stdout.trim();
    assert.ok(real, 'ffmpeg not found');
    const odd = join(TMP, `dir with space 'single' "double" $HOME`);
    mkdirSync(odd);
    const linked = join(odd, "ff'mpeg");
    symlinkSync(real, linked);
    const env = failingFfmpeg(linked);
    assert.equal(env.DEMO_TEST_REAL_FFMPEG, linked);
    const ok = sh(env.FFMPEG, ['-version'], { encoding: 'utf8', env: { ...process.env, ...env } });
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stdout, /^ffmpeg version/);
    const fails = sh(env.FFMPEG, ['-vf', 'blackdetect'], { encoding: 'utf8', env: { ...process.env, ...env } });
    assert.equal(fails.status, 1);
    assert.match(fails.stderr, /fake ffmpeg: no blackdetect/);
  });

  it('fails with a clear message when ffmpeg is missing', () => {
    const out = join(TMP, 'noffmpeg');
    const r = cli([SAMPLE, '--out', out], { FFMPEG: join(TMP, 'no-such-ffmpeg') });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /render: ffmpeg not found/);
    assert.equal(existsSync(out), false);
  });

  it('fails with a clear message when the browser is missing', () => {
    const out = join(TMP, 'nobrowser');
    const r = cli([SAMPLE, '--out', out], { PLAYWRIGHT_BROWSERS_PATH: mkdtempSync(join(TMP, 'no-browsers-')) });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /render: cannot launch Chromium for Playwright/);
    assert.match(r.stderr, /npx playwright install --with-deps chromium/);
    assert.doesNotMatch(r.stderr, /DEMO_KEEP_RAW|raw recording/);
    assert.equal(existsSync(join(out, 'sample.mp4')), false);
  });

  it('with no recording written, DEMO_KEEP_RAW says so and keeps nothing', () => {
    const keep = join(TMP, 'keep-raw-none');
    const r = cli([SAMPLE, '--out', join(TMP, 'nobrowser-keep')], { PLAYWRIGHT_BROWSERS_PATH: mkdtempSync(join(TMP, 'no-browsers-')), DEMO_KEEP_RAW: keep });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /render: DEMO_KEEP_RAW: no raw recording was written, nothing kept/);
    assert.doesNotMatch(r.stderr, /kept the raw recording/);
    assert.match(r.stderr, /render: cannot launch Chromium for Playwright/);
    assert.equal(existsSync(keep), false);
  });

  it('keeps the raw recording of a render that failed after recording', () => {
    const keep = join(TMP, 'keep-raw');
    const r = cli([short(), '--out', join(TMP, 'failed-keep')], { ...failingFfmpeg(), DEMO_KEEP_RAW: keep });
    assert.equal(r.status, 1);
    assert.match(r.stderr, re(`render: kept the raw recording in ${keep}`));
    assert.match(r.stderr, /render: ffmpeg blackdetect failed \(exit 1\)/);
    const kept = readdirSync(keep);
    assert.ok(kept.length > 0 && kept.every((f) => f.endsWith('.webm')), JSON.stringify(kept));
  });

  it('a DEMO_KEEP_RAW that cannot be written does not hide the render error', () => {
    const blocker = join(TMP, 'keep-raw-is-a-file');
    writeFileSync(blocker, 'x');
    const r = cli([short(), '--out', join(TMP, 'failed-nokeep')], { ...failingFfmpeg(), DEMO_KEEP_RAW: join(blocker, 'raw') });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /render: DEMO_KEEP_RAW: could not keep the raw recording in .* \(ENOTDIR\)/);
    assert.match(r.stderr, /render: ffmpeg blackdetect failed \(exit 1\)/);
  });

  it('refuses an invalid transcript before recording anything', () => {
    const out = join(TMP, 'invalid');
    const r = cli([join(HERE, 'render.e2e.test.mjs'), '--out', out]);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /render\.e2e\.test\.mjs:1: not JSON/);
    assert.equal(existsSync(out), false);
  });

  it('refuses a missing --out', () => {
    assert.equal(cli([SAMPLE]).status, 2);
  });
});
