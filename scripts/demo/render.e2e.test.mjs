// End-to-end test of render.mjs: needs Chromium for Playwright, ffmpeg and
// ffprobe, and fails (never skips) when one is missing.
//   node --test scripts/demo/render.e2e.test.mjs
//
// It renders the sample transcript twice, once with --commit (the opening
// caption), and the sample milestone (scripts/demo/sample/m1a) once with
// --commit, into the test's own temporary directories: this is the only
// place the sample milestone is ever rendered (docs/proposals/
// demo-walkthroughs.md §6.7; demo.yml never renders it). It checks the mp4
// (ffprobe: 1280x720 H.264 yuv420p, 30 fps, no audio, faststart, duration
// of the timeline; the milestone's one video and one data stream, and its
// chapters equal to the chapters VTT to the millisecond, titles holding
// each of \ = ; #), that the first frame is the player (its title bar and
// its terminal) and not the black or blank lead-in, that the caption bar
// changes at each VTT cue boundary (a chapter's start and the opening's
// end included), the VTTs, the published transcripts, the checksums, and
// that both sample runs give the same transcript copy. It checks failed
// renders: nothing published, the raw recording kept per milestone, the
// playback deadline. Without the browser, it runs the lead-in cut on
// recordings generated with ffmpeg (lavfi), and checks the caption-change
// thresholds on synthetic caption bars.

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
  chaptersMetadata,
  checkMp4Chapters,
  checkPlayerFrame,
  detectLeadIn,
  encodeArgs,
  ffmpegLeadInProbes,
  leadInLine,
  parseBlackIntervals,
  render,
  renderMilestone,
} from './render.mjs';
import timing from './timing.js';
import { checkMilestone, readTranscript } from './transcript.mjs';
import { parseVtt, toChaptersVtt, toVtt } from './vtt.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const SCRIPT = join(HERE, 'render.mjs');
const SAMPLE = join(HERE, 'sample', 'sample.transcript.jsonl');
const SAMPLE_M1A = join(HERE, 'sample', 'm1a');
const RECORDS = readTranscript(SAMPLE);
const TOTAL_MS = timing.totalMs(timing.buildTimeline(RECORDS));
// The commit of the renders with an opening caption.
const COMMIT = '0123456789ab';
const OPENED = [{ type: 'caption', text: `Demo walk-through at commit ${COMMIT}` }, ...RECORDS];
const JOINED = checkMilestone(SAMPLE_M1A).joined;
const MILESTONE = [{ type: 'caption', text: `M1a at commit ${COMMIT}` }, ...JOINED];
const MILESTONE_MS = timing.totalMs(timing.buildTimeline(MILESTONE));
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

// Every time the caption bar must change: each cue's start and end (a cue
// ends at the next one's start, at a chapter's start or at the opening's
// end, where the bar empties), but 0 and the end of the video.
function barChanges(vttText, totalMs) {
  const times = new Set();
  for (const c of parseVtt(vttText)) for (const t of [c.startMs, c.endMs]) if (t > 0 && t < totalMs) times.add(t);
  return [...times].sort((a, b) => a - b);
}

// Whether a caption bar shows text (the light caption text) or is empty
// (its dark background only). The mean difference of a change to or from
// an empty bar is one text's pixels, not two: a 26-character caption
// emptied measured 4.02, below CAPTION_CHANGED_ABOVE, so such a change is
// checked by the text it shows instead.
const BAR_TEXT_ABOVE = 200;
const BAR_EMPTY_BELOW = 100;
const barMax = (bar) => bar.reduce((m, p) => (p > m ? p : m), 0);
const barHasText = (bar) => barMax(bar) > BAR_TEXT_ABOVE;
const barEmpty = (bar) => barMax(bar) < BAR_EMPTY_BELOW;

// The caption bar is unchanged from 0.5 s to 0.15 s before each change in
// `changes` (ms) and changed across it (0.15 s either side): to another
// caption by the mean difference, and to or from an empty bar (no cue of
// `cues` covers the time) by its text.
function checkBarChanges(mp4, changes, cues) {
  const shown = (ms) => cues.some((c) => c.startMs <= ms && ms < c.endMs);
  for (const ms of changes) {
    const b = ms / 1000;
    const beforeA = captionBar(mp4, b - 0.5);
    const beforeB = captionBar(mp4, b - 0.15);
    const after = captionBar(mp4, b + 0.15);
    assert.ok(captionUnchanged(beforeA, beforeB), `caption bar changed before the cue boundary at ${b} s (mean diff ${meanAbsDiff(beforeA, beforeB).toFixed(2)})`);
    const from = shown(ms - 150);
    const to = shown(ms + 150);
    assert.ok(from || to, `no cue on either side of ${b} s`);
    if (from && to) {
      assert.ok(captionChanged(beforeB, after), `caption bar did not change across the cue boundary at ${b} s (mean diff ${meanAbsDiff(beforeB, after).toFixed(2)})`);
    } else {
      const [text, empty] = from ? [beforeB, after] : [after, beforeB];
      assert.ok(barHasText(text) && barEmpty(empty), `caption bar did not ${from ? 'empty' : 'fill'} at ${b} s (brightest pixel ${barMax(beforeB)} before, ${barMax(after)} after)`);
    }
  }
}

const probeJson = (mp4, ...what) => {
  const r = sh(FFPROBE, ['-v', 'error', ...what, '-of', 'json', mp4], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
};

// The H.264 video stream of every render.
function checkVideoStream(v) {
  assert.equal(v.codec_type, 'video');
  assert.equal(v.codec_name, 'h264');
  assert.equal(v.width, WIDTH);
  assert.equal(v.height, HEIGHT);
  assert.equal(v.pix_fmt, 'yuv420p');
  assert.equal(v.r_frame_rate, `${FPS}/1`);
  assert.equal(v.avg_frame_rate, `${FPS}/1`);
}

// No stream metadata from the recording (-map_metadata:s -1): only the
// tags the mp4 muxer writes itself, with its default handler names.
function checkStreamTags(mp4) {
  for (const st of probeJson(mp4, '-show_streams').streams) {
    const tags = st.tags ?? {};
    if (st.codec_type === 'video') {
      assert.deepEqual(Object.keys(tags).sort(), ['encoder', 'handler_name', 'language', 'vendor_id'], `${mp4}: ${JSON.stringify(tags)}`);
      assert.equal(tags.handler_name, 'VideoHandler');
      assert.equal(tags.language, 'und');
      assert.match(tags.encoder, /^Lavc libx264$/);
    } else {
      assert.equal(st.codec_type, 'data');
      assert.deepEqual(tags, { language: 'eng', handler_name: 'SubtitleHandler' }, mp4);
    }
  }
}

const sumsOf = (dir) =>
  readFileSync(join(dir, 'SHA256SUMS'), 'utf8')
    .trimEnd()
    .split('\n')
    .map((l) => l.split('  '));

describe('render.mjs end to end', () => {
  let first;
  let second;
  let ms;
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
  const outM = join(TMP, 'm');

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
    second = await render(SAMPLE, outB, { log: keepLeadIn, commit: COMMIT });
    ms = await renderMilestone(SAMPLE_M1A, outM, { log: keepLeadIn, commit: COMMIT });
  });

  it('writes the mp4, the VTT, the transcript copy and SHA256SUMS, and nothing else', () => {
    for (const out of [outA, outB]) assert.deepEqual(readdirSync(out).sort(), ['SHA256SUMS', 'sample.mp4', 'sample.transcript.jsonl', 'sample.vtt']);
    assert.deepEqual(first.mp4, join(outA, 'sample.mp4'));
  });

  it('writes the milestone outputs under the milestone id, and nothing else (no staging directory left)', () => {
    assert.deepEqual(readdirSync(outM).sort(), ['SHA256SUMS', 'm1a.chapters.vtt', 'm1a.milestone.json', 'm1a.mp4', 'm1a.transcript.jsonl', 'm1a.vtt']);
    assert.equal(ms.mp4, join(outM, 'm1a.mp4'));
    assert.equal(ms.chaptersVtt, join(outM, 'm1a.chapters.vtt'));
    assert.equal(ms.manifest, join(outM, 'm1a.milestone.json'));
    assert.equal(ms.chapters, 2);
    assert.equal(ms.opening, `M1a at commit ${COMMIT}`);
  });

  it('encodes 1280x720 H.264 yuv420p at a fixed 30 fps, no audio, for the length of the timeline', () => {
    for (const [r, totalMs] of [
      [first, TOTAL_MS],
      [second, TOTAL_MS + timing.OPENING_MS],
    ]) {
      const probe = probeJson(r.mp4, '-show_streams', '-show_format', '-show_chapters');
      assert.equal(probe.streams.length, 1, 'one stream: no audio, and no chapter track without a chapter');
      checkVideoStream(probe.streams[0]);
      assert.deepEqual(probe.chapters, []);
      const duration = Number(probe.format.duration);
      assert.ok(Math.abs(duration - totalMs / 1000) <= FRAME_SLACK_S, `duration ${duration} s, timeline ${totalMs / 1000} s`);
    }
    assert.equal(second.totalMs, TOTAL_MS + timing.OPENING_MS);
  });

  it('the milestone mp4: one video stream, one data stream (the chapter track), no audio, for the length of the timeline', () => {
    const probe = probeJson(ms.mp4, '-show_streams', '-show_format');
    assert.deepEqual(probe.streams.map((s) => s.codec_type).sort(), ['data', 'video']);
    checkVideoStream(probe.streams.find((s) => s.codec_type === 'video'));
    const duration = Number(probe.format.duration);
    assert.ok(Math.abs(duration - MILESTONE_MS / 1000) <= FRAME_SLACK_S, `duration ${duration} s, timeline ${MILESTONE_MS / 1000} s`);
    assert.equal(ms.totalMs, MILESTONE_MS);
    // No metadata but the chapters: the container's own brand tags only,
    // as without chapters.
    for (const r of [first, second, ms]) {
      const tags = Object.keys(probeJson(r.mp4, '-show_format').format.tags ?? {}).sort();
      assert.deepEqual(tags, ['compatible_brands', 'major_brand', 'minor_version'], r.mp4);
      checkStreamTags(r.mp4);
    }
  });

  it('the mp4 chapters equal the chapters VTT to the millisecond, titles (with \\ = ; #) included', (t) => {
    const { chapters } = probeJson(ms.mp4, '-show_chapters');
    const vtt = parseVtt(readFileSync(ms.chaptersVtt, 'utf8'));
    t.diagnostic(`mp4 chapters ${JSON.stringify(chapters.map((c) => [c.start, c.end, c.tags?.title]))}`);
    assert.equal(chapters.length, 2);
    assert.deepEqual(
      chapters.map((c) => ({ timeBase: c.time_base, startMs: c.start, endMs: c.end, title: c.tags?.title })),
      vtt.map((c) => ({ timeBase: '1/1000', startMs: c.startMs, endMs: c.endMs, title: c.text })),
    );
    const titles = chapters.map((c) => c.tags.title);
    for (const ch of ['\\', '=', ';', '#']) assert.ok(titles.some((x) => x.includes(ch)), `a title with ${ch}`);
    // Chapter 1 covers the opening; the last ends at the end of the video.
    assert.equal(vtt[0].startMs, 0);
    assert.equal(vtt.at(-1).endMs, MILESTONE_MS);
  });

  it('puts the moov box before mdat (faststart)', () => {
    for (const r of [first, ms]) {
      const boxes = topLevelBoxes(r.mp4);
      assert.ok(boxes.includes('moov') && boxes.includes('mdat'), boxes.join(','));
      assert.ok(boxes.indexOf('moov') < boxes.indexOf('mdat'), boxes.join(','));
    }
  });

  it('cuts the lead-in: the first frame already shows the player and the first caption', (t) => {
    for (const line of [...leadInLines, ...summaryLines]) t.diagnostic(line);
    // The cut exists and is within the page clock's late bound (render()
    // enforces it). No minimum and no early-side bound: a recording whose
    // first frame comes late holds less than LEAD_IN_MS of black and its
    // cut is still t0, and the estimate runs late by the start-up time,
    // which load makes as long as it likes. Frame 0 (below) and the caption
    // changes at the cues check where the cut is.
    for (const r of [first, second, ms]) {
      assert.ok(Number.isFinite(r.leadInSeconds) && r.leadInSeconds > 0, `lead-in cut ${r.leadInSeconds}`);
      assert.ok(r.leadInDeltaMs <= LEAD_IN_LATE_SLACK_MS, `delta ${r.leadInDeltaMs} ms`);
      // render() checked the raw frame at the cut: the player's light title
      // bar over its dark terminal.
      t.diagnostic(`frame at the cut: title bar mean grey ${r.leadInFrame.titleBar.toFixed(1)}, terminal ${r.leadInFrame.terminal.toFixed(1)}`);
      assert.ok(r.leadInFrame.titleBar >= TITLE_BAR_MIN_GREY && r.leadInFrame.terminal <= TERMINAL_MAX_GREY, JSON.stringify(r.leadInFrame));
    }
    // Frame 0 of each mp4 shows both regions too, and a caption: the first
    // caption, or the opening.
    for (const r of [first, second, ms]) {
      const frame0 = checkPlayerFrame(firstFrame(r.mp4));
      assert.deepEqual(frame0.problems, [], `frame 0 of ${r.mp4} is not the player`);
      assert.ok(captionBar(r.mp4, 0).some((p) => p > 200), `no caption text in frame 0 of ${r.mp4}`);
    }
  });

  it('logs the lead-in cut, page-clock estimate and delta of each render, once', () => {
    assert.deepEqual(
      leadInLines,
      [first, second, ms].map((r) => `render: ${leadInLine({ cutSeconds: r.leadInSeconds, deltaMs: r.leadInDeltaMs }, r.leadInEstimateMs)}`),
    );
  });

  it('changes the caption bar at each VTT cue boundary and not between them', () => {
    const vtt = readFileSync(first.vtt, 'utf8');
    checkBarChanges(first.mp4, barChanges(vtt, TOTAL_MS), parseVtt(vtt));
  });

  it('with --commit, the opening caption ends at OPENING_MS, where the step-0 caption replaces it', () => {
    const vtt = readFileSync(second.vtt, 'utf8');
    const changes = barChanges(vtt, second.totalMs);
    assert.equal(changes[0], timing.OPENING_MS);
    checkBarChanges(second.mp4, changes, parseVtt(vtt));
  });

  it('the milestone: the bar changes at each cue, empties at the opening\'s end and at each chapter start', () => {
    const vtt = readFileSync(ms.vtt, 'utf8');
    const changes = barChanges(vtt, MILESTONE_MS);
    const chapterStarts = timing.chapterCues(MILESTONE).slice(1).map((c) => c.startMs);
    // Step 0 is a chapter: the opening's cue ends at OPENING_MS, and each
    // later chapter's start ends the caption before it.
    assert.equal(changes[0], timing.OPENING_MS);
    for (const s of chapterStarts) assert.ok(changes.includes(s), `chapter start ${s}`);
    checkBarChanges(ms.mp4, changes, parseVtt(vtt));
    // During each title card the bar is empty.
    for (const c of timing.chapterCues(MILESTONE)) {
      const card = timing.buildTimeline(MILESTONE)[MILESTONE.findIndex((r) => r.type === 'chapter' && r.text === c.text)];
      assert.ok(barEmpty(captionBar(ms.mp4, (card.startMs + card.endMs) / 2000)), `bar not empty during the card of ${c.text}`);
    }
  });

  it('writes one VTT cue per caption, timed by timing.js', () => {
    const vtt = readFileSync(first.vtt, 'utf8');
    assert.equal(vtt, toVtt(RECORDS));
    assert.equal(parseVtt(vtt).length, RECORDS.filter((r) => r.type === 'caption').length);
    assert.equal(first.captions, 3);
    assert.equal(readFileSync(second.vtt, 'utf8'), toVtt(OPENED));
    assert.equal(parseVtt(readFileSync(second.vtt, 'utf8'))[0].id, 'opening');
  });

  it('the milestone: the captions VTT, the chapters VTT, the joined transcript and the manifest copy', () => {
    assert.equal(readFileSync(ms.vtt, 'utf8'), toVtt(MILESTONE));
    assert.equal(readFileSync(ms.chaptersVtt, 'utf8'), toChaptersVtt(MILESTONE));
    // The joined golden stream exactly: steps renumbered, no opening record.
    const published = readFileSync(ms.transcript, 'utf8');
    assert.equal(published, JOINED.map((r) => `${JSON.stringify(r)}\n`).join(''));
    assert.ok(published.split('\n').filter(Boolean).every((l) => Number.isSafeInteger(JSON.parse(l).step)));
    assert.ok(!published.includes(COMMIT));
    assert.deepEqual(readFileSync(ms.manifest), readFileSync(join(SAMPLE_M1A, 'milestone.json')));
  });

  it('writes SHA256SUMS that verify, sorted by name', () => {
    for (const [out, names] of [
      [outA, ['sample.mp4', 'sample.transcript.jsonl', 'sample.vtt']],
      [outM, ['m1a.chapters.vtt', 'm1a.milestone.json', 'm1a.mp4', 'm1a.transcript.jsonl', 'm1a.vtt']],
    ]) {
      const lines = sumsOf(out);
      assert.deepEqual(
        lines.map((l) => l[1]),
        names,
      );
      for (const [hash, name] of lines) assert.equal(hash, sha256(join(out, name)), name);
      const check = sh('sha256sum', ['--strict', '-c', 'SHA256SUMS'], { cwd: out, encoding: 'utf8' });
      assert.equal(check.status, 0, check.stdout + check.stderr);
    }
  });

  it('gives an identical transcript copy on a rerun (the mp4 is not compared), with or without --commit', () => {
    assert.equal(sha256(second.transcript), sha256(first.transcript));
    assert.equal(sha256(first.transcript), sha256(SAMPLE));
  });

  it('refuses to render the same outputs again into a directory that has them', async () => {
    const sums = readFileSync(join(outM, 'SHA256SUMS'));
    await assert.rejects(renderMilestone(SAMPLE_M1A, outM, { log: () => {} }), (e) => e.constructor.name === 'RenderError' && /^--out .*: m1a\.mp4 already exists; .*: a render never replaces a published file/.test(e.message));
    assert.deepEqual(readFileSync(join(outM, 'SHA256SUMS')), sums);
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

describe('the encode of generated recordings: chapters and stream metadata (ffmpeg only, no browser)', () => {
  // A stream with two chapters, and a recording of it: 0.4 s of black,
  // then a still frame, as a webm whose stream has a title and a handler
  // name (as a recording could), cut at 0.4 s.
  const played = [
    { step: 0, type: 'chapter', text: 'M1a-1: first; a=b' },
    { step: 1, type: 'caption', text: 'a caption' },
    { step: 2, type: 'chapter', text: 'M1a-2: second #2 \\ x' },
    { step: 3, type: 'caption', text: 'another caption' },
  ];
  const totalMs = timing.totalMs(timing.buildTimeline(played));
  const CUT = 0.4;
  const raw = join(TMP, 'tagged.webm');
  before(() => {
    const plain = join(TMP, 'plain.webm');
    const size = `s=${WIDTH}x${HEIGHT}:r=${RECORDING_FPS}`;
    let r = sh(FFMPEG, ['-v', 'error', '-y', '-f', 'lavfi', '-i', `color=c=black:${size}:d=${CUT}`, '-f', 'lavfi', '-i', `color=c=0x161b22:${size}:d=${totalMs / 1000 + 1}`, '-filter_complex', '[0:v][1:v]concat=n=2:v=1:a=0,format=yuv420p[v]', '-map', '[v]', '-c:v', 'libvpx', '-deadline', 'realtime', '-cpu-used', '8', '-b:v', '200k', plain], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    r = sh(FFMPEG, ['-v', 'error', '-y', '-i', plain, '-c', 'copy', '-metadata:s:v:0', 'title=STREAMTITLE-not-wanted', '-metadata:s:v:0', 'handler_name=HANDLER-not-wanted', '-metadata', 'title=GLOBAL-not-wanted', raw], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    assert.match(JSON.stringify(probeJson(raw, '-show_streams').streams[0].tags), /STREAMTITLE-not-wanted/);
  });
  // encodeArgs with the given metadata text, `change` applied to the args.
  const encode = (name, metadataText, change = (a) => a) => {
    const metadata = join(TMP, `${name}.ffmetadata`);
    writeFileSync(metadata, metadataText);
    const out = join(TMP, `${name}.mp4`);
    const r = sh(FFMPEG, change(encodeArgs({ rawPath: raw, metadata, cutSeconds: CUT, totalMs, out })), { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    return out;
  };

  it('keeps the chapters exactly (checkMp4Chapters passes) and no metadata of the recording', () => {
    const out = encode('chaptered', chaptersMetadata(played));
    assert.doesNotThrow(() => checkMp4Chapters(FFPROBE, out, played));
    checkStreamTags(out);
    assert.deepEqual(Object.keys(probeJson(out, '-show_format').format.tags ?? {}).sort(), ['compatible_brands', 'major_brand', 'minor_version']);
    const bytes = readFileSync(out);
    for (const leak of ['STREAMTITLE', 'HANDLER-not', 'GLOBAL-not']) assert.equal(bytes.includes(leak), false, leak);
  });

  it('without -map_metadata:s -1 the stream title and handler name would reach the mp4 (why it is there)', () => {
    const out = encode('leaky', chaptersMetadata(played), (a) => a.filter((x, i) => !(x === '-map_metadata:s' || a[i - 1] === '-map_metadata:s')));
    const bytes = readFileSync(out);
    assert.ok(bytes.includes('STREAMTITLE-not-wanted') && bytes.includes('HANDLER-not-wanted'));
  });

  it('ffmpeg 6.1.1 corrupts a title that ends in an escaped backslash, and checkMp4Chapters fails it', () => {
    // Written by hand: escapeFfmetadata and the checker refuse such a title.
    const ending = [{ ...played[0], text: 'M1a-1: ends \\' }, ...played.slice(1)];
    const text = chaptersMetadata(played).replace('title=M1a-1: first\\; a\\=b\n', 'title=M1a-1: ends \\\\\n');
    assert.ok(text.includes('title=M1a-1: ends \\\\\n'), text);
    const out = encode('backslash', text);
    assert.throws(() => checkMp4Chapters(FFPROBE, out, ending), (e) => e.constructor.name === 'RenderError' && /^the mp4 chapters differ from the timeline's: /.test(e.message), 'the quirk did not show');
  });

  it('a chapter shifted by the cut (no -itsoffset) fails checkMp4Chapters', () => {
    const out = encode('shifted', chaptersMetadata(played), (a) => a.filter((x, i) => !(x === '-itsoffset' || a[i - 1] === '-itsoffset')));
    assert.throws(() => checkMp4Chapters(FFPROBE, out, played), (e) => e.constructor.name === 'RenderError' && /chapter 2 starts at \d+ ms, not \d+ ms/.test(e.message), 'no shift');
  });
});

describe('the caption-bar change thresholds (pure)', () => {
  it('an empty bar and a bar with text are told apart by their brightest pixel', () => {
    const empty = Buffer.alloc(1280 * 110, 14);
    const pulse = Buffer.alloc(1280 * 110, 16);
    const text = Buffer.from(empty);
    for (let x = 600; x < 700; x += 3) text[50 * 1280 + x] = 230;
    assert.ok(barEmpty(empty) && barEmpty(pulse) && !barHasText(empty));
    assert.ok(barHasText(text) && !barEmpty(text));
    assert.ok(BAR_EMPTY_BELOW < BAR_TEXT_ABOVE);
  });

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

  it('fails with a clear message when the browser is missing, and publishes nothing', () => {
    const out = join(TMP, 'nobrowser');
    const r = cli([SAMPLE, '--out', out], { PLAYWRIGHT_BROWSERS_PATH: mkdtempSync(join(TMP, 'no-browsers-')) });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /render: cannot launch Chromium for Playwright/);
    assert.match(r.stderr, /npx playwright install --with-deps chromium/);
    assert.doesNotMatch(r.stderr, /DEMO_KEEP_RAW|raw recording/);
    // The output directory exists (the pre-check made it) and is empty: no
    // file, no staging directory.
    assert.deepEqual(readdirSync(out), []);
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

  it('keeps the raw recording of a render that failed after recording, in <DEMO_KEEP_RAW>/<name>/', () => {
    const keep = join(TMP, 'keep-raw');
    const out = join(TMP, 'failed-keep');
    const r = cli([short(), '--out', out], { ...failingFfmpeg(), DEMO_KEEP_RAW: keep });
    assert.equal(r.status, 1);
    assert.match(r.stderr, re(`render: kept the raw recording in ${keep}/short\n`));
    assert.match(r.stderr, /render: ffmpeg blackdetect failed \(exit 1\)/);
    assert.deepEqual(readdirSync(keep), ['short']);
    const kept = readdirSync(join(keep, 'short'));
    assert.ok(kept.length > 0 && kept.every((f) => f.endsWith('.webm')), JSON.stringify(kept));
    assert.deepEqual(readdirSync(out), [], 'nothing published, no staging directory left');
  });

  // A one-journey milestone <TMP>/<parent>/<m> of a chapter and a caption: a
  // few seconds of recording (not the sample milestone, which only the end
  // to end render above renders).
  const tinyMilestone = (parent, id) => {
    const dir = join(TMP, parent, id.toLowerCase());
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'milestone.json'), JSON.stringify({ milestone: id, journeys: [`${id}-1`] }));
    writeFileSync(join(dir, `${id.toLowerCase()}-1.jsonl`), `${JSON.stringify({ step: 0, type: 'chapter', text: `${id}-1: SAMPLE failed render` })}\n{"step":1,"type":"caption","text":"SAMPLE: a failed render"}\n`);
    return dir;
  };

  it('with --milestone, renders every directory after a failure, keeps each raw recording in its own subdirectory, publishes nothing failed', () => {
    const keep = join(TMP, 'keep-raw-milestones');
    const out = join(TMP, 'failed-milestones');
    const one = tinyMilestone('tiny-a', 'M1a');
    const two = tinyMilestone('tiny-b', 'M1b');
    const r = cli(['--milestone', one, two, '--out', out, '--commit', 'abc1234'], { ...failingFfmpeg(), DEMO_KEEP_RAW: keep });
    assert.equal(r.status, 1);
    assert.equal(r.stderr.match(/render: ffmpeg blackdetect failed \(exit 1\)/g)?.length, 2, r.stderr);
    assert.match(r.stderr, re(`render: kept the raw recording in ${keep}/m1a\n`));
    assert.match(r.stderr, re(`render: kept the raw recording in ${keep}/m1b\n`));
    assert.ok(r.stderr.endsWith(`render: 2 of 2 milestone(s) failed: ${one}, ${two}\n`), r.stderr);
    assert.deepEqual(readdirSync(keep).sort(), ['m1a', 'm1b']);
    for (const m of ['m1a', 'm1b']) assert.ok(readdirSync(join(keep, m)).every((f) => f.endsWith('.webm')), m);
    assert.deepEqual(readdirSync(out), []);
  });

  it('gives up a playback past its deadline: the browser is closed, nothing is published', async () => {
    const out = join(TMP, 'deadline');
    const env = { ...process.env };
    delete env.DEMO_KEEP_RAW;
    const started = Date.now();
    const warnings = [];
    await assert.rejects(
      render(short(), out, { env, log: () => {}, warn: (l) => warnings.push(l), playbackDeadlineMs: 500 }),
      (e) => {
        assert.equal(e.message, `the playback did not finish within 0.500 s (a timeline of ${(timing.totalMs(timing.buildTimeline([{ step: 0, type: 'caption', text: 'SAMPLE: a failed render' }])) / 1000).toFixed(3)} s): the browser was closed`);
        return true;
      },
    );
    assert.ok(Date.now() - started < 15000, `took ${Date.now() - started} ms`);
    assert.deepEqual(readdirSync(out), []);
    assert.deepEqual(warnings, []);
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
