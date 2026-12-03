#!/usr/bin/env node
// Renders a demo transcript, or a milestone directory, to a video
// (docs/proposals/demo-walkthroughs.md §2 "Rendering", §6.4, §6.5).
//
//   node scripts/demo/render.mjs <transcript.jsonl> --out <dir> [--commit SHA] [--secret-env NAME]... [--secret-file PATH]...
//   node scripts/demo/render.mjs --milestone <dir>... --out <dir> [--commit SHA] [--secret-env NAME]... [--secret-file PATH]...
//
// Writes into <dir>, for <name>.transcript.jsonl or <name>.jsonl:
//   <name>.mp4               H.264, yuv420p, 1280x720, 30 fps, no audio, faststart
//   <name>.vtt               WebVTT captions (timing.js, as the player shows them)
//   <name>.chapters.vtt      the chapters (kind="chapters"), only when the
//                            transcript has a chapter record (at its step 0)
//   <name>.transcript.jsonl  a byte copy of the transcript
// and for a milestone directory (transcript.mjs checkMilestone), <m> the
// lower case of its validated milestone id, never a path:
//   <m>.mp4                  as above, with one chapter per journey
//   <m>.vtt, <m>.chapters.vtt  the captions and the chapters (kind="chapters")
//   <m>.transcript.jsonl     the joined stream, steps renumbered, no opening
//   <m>.milestone.json       a byte copy of the checked manifest
// and adds their lines to SHA256SUMS (sha256sum -c format, sorted by name).
//
// --commit <7 to 12 lower-case hex digits> plays an opening caption for
// timing.js OPENING_MS before step 0 ("<milestone id> at commit <sha>", or
// "Demo walk-through at commit <sha>" for a single transcript): it shifts
// no step and is in no published transcript. It is validated as played,
// alone and in a pair window with the first record (checkOpening).
//
// Publication is staged (publishStaged): a pre-check that none of the
// render's output names exists and that SHA256SUMS parses strictly and
// lists none of them; the render into a staging directory inside <dir>;
// then each file linked in (never replacing a file) and SHA256SUMS
// rewritten through a rename. A failure removes what it published and
// leaves SHA256SUMS as it was. With --milestone every directory is
// rendered, a failed one does not stop the next, and the exit status is 1
// when any failed. The playback has a deadline (the timeline plus
// PLAYBACK_SLACK_MS, then the browser is closed) and every ffmpeg and
// ffprobe call a timeout with SIGKILL.
//
// The transcript is validated first (transcript.mjs). Chromium, driven by
// Playwright, records player.html (recordVideo, 1280x720) while it plays the
// records; ffmpeg cuts the load lead-in and encodes. The player holds a pure
// black screen for timing.js LEAD_IN_MS before its first frame (t0); the
// renderer runs ffmpeg's blackdetect filter on the recording and starts the
// mp4 at the end of its one black interval, so time 0 of the mp4 is t0 of
// the timeline and the VTT cues line up (to about a frame of the 25 fps
// recording, as measured; see the README: a measurement, not a guarantee).
// Every render logs the cut, the page clock's estimate of t0 and their
// difference. The render fails, with every number, when: there is more
// than one black interval (ambiguous); the cut is later than that estimate
// by more than two recording frames (the t0 condition); the frame at the
// cut does not show the player, its light title bar over its dark terminal
// (check 1); or the interval starts after the first frame and frame 0, or
// the frame one recording frame before the black, shows the player, which
// is never visible before t0, so that black is a blackout after t0 (check
// 2; detectLeadIn). During the lead-in the player repaints a 4px corner square in two shades that
// blackdetect counts as black, so the screencast keeps receiving black
// frames (twice locally, before that repaint existed, a render found no
// black interval at all), and stops LEAD_IN_QUIET_MS before t0: a
// screencast busy with that repaint delivered the t0 frame late and the
// cut with it (see the README). DEMO_KEEP_RAW=<dir> keeps the raw
// recording of a failed render for inspection, in <dir>/<name>/; a copy
// that fails is reported on stderr and never replaces the render's own
// error.
//
// Missing ffmpeg, ffprobe or browser is an error (exit 1), never a skip.
// FFMPEG and FFPROBE override the binaries' paths.

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import timing from './timing.js';
import { argumentLabel, checkMilestone, configuredSecrets, printableName, readNoFollow, recordsFromBytes, validateTranscript } from './transcript.mjs';
import { toChaptersVtt, toVtt } from './vtt.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
export const WIDTH = 1280;
export const HEIGHT = 720;
export const FPS = 30;
// Largest accepted gap between a step's planned and actual start in the
// page. A larger one means the recording is out of step with the VTT.
export const MAX_DRIFT_MS = 500;

export class RenderError extends Error {}

export function outputName(transcriptPath) {
  return basename(transcriptPath).replace(/\.jsonl$/, '').replace(/\.transcript$/, '');
}

// Every ffmpeg and ffprobe call has a deadline: TOOL_TIMEOUT_MS, and for a
// call that reads or writes the recording (blackdetect, the frame checks,
// the duration probe, the encode) toolTimeoutMs(the timeline's length), which
// adds four times the timeline. A call past it is killed with SIGKILL, which
// a hung process cannot ignore.
export const TOOL_TIMEOUT_MS = 120_000;
export function toolTimeoutMs(mediaMs) {
  return TOOL_TIMEOUT_MS + 4 * Math.ceil(mediaMs);
}

// Runs a tool, killed with SIGKILL after `timeoutMs`. Its messages print
// the command, its arguments (an argument can be an --out path) and each
// line of its stderr tail (ffmpeg echoes its paths) through printableName.
export function run(cmd, args, what, { encoding = 'utf8', timeoutMs = TOOL_TIMEOUT_MS } = {}) {
  const r = spawnSync(cmd, args, { encoding, maxBuffer: 64 * 1024 * 1024, timeout: timeoutMs, killSignal: 'SIGKILL' });
  if (r.error) {
    if (r.error.code === 'ETIMEDOUT') {
      throw new RenderError(`${what} did not finish within ${(timeoutMs / 1000).toFixed(3)} s and was killed (${r.signal ?? 'SIGKILL'}): ${[cmd, ...args].map(printableName).join(' ')}`);
    }
    throw new RenderError(
      r.error.code === 'ENOENT'
        ? `${what} not found (${printableName(cmd)}): install it (Ubuntu: apt-get install ffmpeg) or set its path`
        : `${what}: ${printableName(r.error.message)}`,
    );
  }
  if (r.status !== 0) {
    const tail = String(r.stderr).slice(-4000).split('\n').map(printableName).join('\n');
    throw new RenderError(`${what} failed (exit ${r.status}): ${[cmd, ...args].map(printableName).join(' ')}\n${tail}`);
  }
  return r;
}

export function requireTools(env = process.env) {
  const ffmpeg = env.FFMPEG || 'ffmpeg';
  const ffprobe = env.FFPROBE || 'ffprobe';
  run(ffmpeg, ['-hide_banner', '-version'], 'ffmpeg');
  run(ffprobe, ['-hide_banner', '-version'], 'ffprobe');
  const encoders = run(ffmpeg, ['-hide_banner', '-encoders'], 'ffmpeg').stdout;
  if (!/\blibx264\b/.test(encoders)) throw new RenderError(`ffmpeg (${printableName(ffmpeg)}) has no libx264 encoder`);
  return { ffmpeg, ffprobe };
}

// Every black interval blackdetect reported, in order: [{ start, end }].
export function parseBlackIntervals(stderr) {
  return [...String(stderr).matchAll(/black_start:\s*([\d.]+)\s+black_end:\s*([\d.]+)/g)].map((m) => ({ start: Number(m[1]), end: Number(m[2]) }));
}

// Playwright's recordVideo writes 25 fps (its FfmpegVideoRecorder, -r 25).
export const RECORDING_FPS = 25;
export const RECORDING_FRAME_MS = 1000 / RECORDING_FPS;
// The page-clock check of the lead-in cut is a one-sided late bound. The
// estimate is t0 in the page's epoch time less Date.now() taken just before
// newPage() is called (both wall clock). The recording cannot start before
// that call: Playwright times its frames from a recorder created inside
// newPage(), and time 0 of the webm is no earlier than that. So t0 in the
// recording is at most the estimate, plus the time the t0 frame takes to
// reach the screencast and the 25 fps frame grid: LEAD_IN_LATE_SLACK_MS,
// two recording frames. How much earlier than the estimate the cut is
// depends on how long newPage() and the first frame take, which is
// unbounded under load (with 8 renders at once newPage() returned 87 to
// 298 ms late, and the video started from 177 ms before to 383 ms after
// it returned), so there is no early-side clock check. None is needed in
// the usual case: the cut is the end of the lead-in's black interval, the
// first non-black frame, and the player shows nothing but black from its
// load until t0. The exception is a recording that caught a black start-up
// frame and none of the lead-in (for example one black frame, then a blank
// white page until the player appears at 0.640 s, cut at 0.040 s): the
// cut is early, and detectLeadIn fails it when the frame at the cut is not
// the player (checkPlayerFrame), as there. A black start-up frame followed
// directly by the player is not detected. The bound catches a
// cut later than the start-up time plus 80 ms
// (measured start-up 69-503 ms under 8 concurrent renders), for example a
// recording whose frames froze for 4.4 s after t0 under load, black from
// 0.12 to 5.24 s. A cut a frame or two off is caught by nothing here; the
// quiet lead-in, checked by the e2e test, is what keeps the cut on its
// frame.
export const LEAD_IN_LATE_SLACK_MS = 2 * RECORDING_FRAME_MS;
// The one blackdetect run: any black frame counts (the player's own frames
// are never black).
export const LEAD_IN_FILTER = 'blackdetect=d=0.01:pix_th=0.05:pic_th=0.98';

// The player's picture (player.html), in rows of the WIDTH x HEIGHT frame:
// the light title bar (#d0d7de, 36 px) and below it the dark terminal
// (#161b22) down to the caption bar (112 px). The frame at the cut must
// show both: the title bar's mean grey at least TITLE_BAR_MIN_GREY, and the
// terminal's from TERMINAL_MIN_GREY to TERMINAL_MAX_GREY. A real recording's
// frame at the cut measured title bar 209.9 (dark title text included) and
// terminal 26.0 (empty), so the margins are about 60 below the title bar,
// 16 below the terminal and 74 above it; a terminal full of text stays far
// below 100. A blank white page fails the terminal's maximum, a black or
// blank dark frame the title bar, and a light strip over black the
// terminal's minimum.
export const TITLE_BAR_ROWS = { top: 0, bottom: 36 };
export const TERMINAL_ROWS = { top: 36, bottom: HEIGHT - 112 };
export const TITLE_BAR_MIN_GREY = 150;
export const TERMINAL_MIN_GREY = 10;
export const TERMINAL_MAX_GREY = 100;

// Mean of the 8-bit grey frame `grey` (WIDTH x HEIGHT) over rows
// top <= y < bottom.
function rowsMean(grey, { top, bottom }) {
  let sum = 0;
  for (let i = top * WIDTH; i < bottom * WIDTH; i++) sum += grey[i];
  return sum / ((bottom - top) * WIDTH);
}

// Measures the frame at the cut (8-bit grey, WIDTH x HEIGHT, row-major).
// Returns { titleBar, terminal, problems }: the two region means and what
// is wrong with them (empty when the frame shows the player). A buffer of
// the wrong size (no frame at the cut) is a problem too.
export function checkPlayerFrame(grey) {
  if (!grey || grey.length !== WIDTH * HEIGHT) {
    return { titleBar: NaN, terminal: NaN, problems: [`no ${WIDTH}x${HEIGHT} frame (${grey?.length ?? 0} bytes of grey)`] };
  }
  const titleBar = rowsMean(grey, TITLE_BAR_ROWS);
  const terminal = rowsMean(grey, TERMINAL_ROWS);
  const problems = [];
  if (!(titleBar >= TITLE_BAR_MIN_GREY)) {
    problems.push(`no light title bar (rows ${TITLE_BAR_ROWS.top}-${TITLE_BAR_ROWS.bottom - 1} mean grey ${titleBar.toFixed(1)}, at least ${TITLE_BAR_MIN_GREY} needed)`);
  }
  if (!(terminal <= TERMINAL_MAX_GREY)) {
    problems.push(`no dark terminal (rows ${TERMINAL_ROWS.top}-${TERMINAL_ROWS.bottom - 1} mean grey ${terminal.toFixed(1)}, at most ${TERMINAL_MAX_GREY} allowed)`);
  }
  if (!(terminal >= TERMINAL_MIN_GREY)) {
    problems.push(`no terminal background (rows ${TERMINAL_ROWS.top}-${TERMINAL_ROWS.bottom - 1} mean grey ${terminal.toFixed(1)}, at least ${TERMINAL_MIN_GREY} needed)`);
  }
  return { titleBar, terminal, problems };
}

// Finds the lead-in cut. `detect(filter)` runs blackdetect on the raw
// recording and returns ffmpeg's stderr; `frameAt(seconds)` returns the
// recording's frame at that time, as the encode's seek finds it, in 8-bit
// grey (WIDTH x HEIGHT); `estimateMs` is the page-clock estimate of t0 in
// the recording (an upper bound on it, to within LEAD_IN_LATE_SLACK_MS).
// The recording must hold exactly one black interval, the lead-in, and the
// cut is its end. Returns { cutSeconds, black, deltaMs, frame }, deltaMs
// the cut less the estimate, frame the checkPlayerFrame() of the frame at
// the cut. Throws a RenderError with every number and every black interval
// when there is no black interval; when there is more than one, as
// ambiguous (the player's frames are never black, so the others are a
// start-up flash or frames that froze or went blank, and which one ends at
// t0 cannot be told: a brief blackout after t0 ending near the estimate
// looks like a lead-in); when the cut is later than estimateMs +
// LEAD_IN_LATE_SLACK_MS; when the frame at the cut is not the player (its
// light title bar over its dark terminal): a black start-up frame followed
// by a blank page, with none of the lead-in, gives one black interval and
// a cut that is early, which no clock bound catches; and when the black
// interval starts after the first frame and frame 0, or the frame one
// recording frame before the black, shows the player: the player is never
// shown before t0, so that interval is a blackout after t0 (a recording
// that caught none of the lead-in), and its end is late. Not detected: a
// black start-up frame followed directly by the player (one black interval
// from 0, its end a player frame), and a blank frame between the player
// and a blackout when frame 0 is not the player either. Such a cut is
// never used: a failed render is better than a misaligned video.
export function detectLeadIn({ estimateMs, detect, frameAt }) {
  if (typeof frameAt !== 'function') throw new TypeError('detectLeadIn: frameAt(seconds) is required: the frame at the cut is always checked');
  const boundMs = estimateMs + LEAD_IN_LATE_SLACK_MS;
  const intervals = parseBlackIntervals(detect(LEAD_IN_FILTER));
  const numbers = `page-clock estimate ${Math.round(estimateMs)} ms, late bound ${Math.round(boundMs)} ms (estimate + ${LEAD_IN_LATE_SLACK_MS} ms, two ${RECORDING_FPS} fps frames)`;
  if (intervals.length === 0) throw new RenderError(`no black lead-in found in the recording: ${numbers}`);
  const deltaOf = (i) => Math.round(Math.round(i.end * 1000) - estimateMs);
  if (intervals.length > 1) {
    throw new RenderError(
      `lead-in cut is ambiguous: ${intervals.length} black intervals, and the player's frames are never black, so only one can be the lead-in ` +
        `(the others are a start-up flash, or frames that froze or went blank): ${numbers}; black intervals ` +
        intervals.map((i) => `${i.start.toFixed(3)}-${i.end.toFixed(3)} s (delta ${deltaOf(i)} ms)`).join(', '),
    );
  }
  const [black] = intervals;
  const deltaMs = deltaOf(black);
  if (Math.round(black.end * 1000) > boundMs) {
    throw new RenderError(
      `lead-in cut ${black.end.toFixed(3)} s is later than the page clock allows: ${numbers}, delta ${deltaMs} ms; ` +
        `black interval ${black.start.toFixed(3)}-${black.end.toFixed(3)} s`,
    );
  }
  const frame = checkPlayerFrame(frameAt(black.end));
  if (frame.problems.length) {
    throw new RenderError(
      `lead-in cut ${black.end.toFixed(3)} s does not show the player: the frame at the cut has ${frame.problems.join(' and ')}; ` +
        `the recording likely caught a black start-up frame and none of the lead-in: ${numbers}, delta ${deltaMs} ms; ` +
        `black interval ${black.start.toFixed(3)}-${black.end.toFixed(3)} s`,
    );
  }
  if (black.start > 0) {
    // Frame 0 is the start-up page or black in a recording that caught the
    // lead-in, never the player.
    const first = checkPlayerFrame(frameAt(0));
    if (first.problems.length === 0) {
      throw new RenderError(
        `lead-in cut ${black.end.toFixed(3)} s: the player was visible at the start of the recording (a blackout, not the lead-in): ` +
          `the frame at 0.000 s shows the player ` +
          `(title bar mean grey ${first.titleBar.toFixed(1)}, terminal ${first.terminal.toFixed(1)}): ${numbers}, delta ${deltaMs} ms; ` +
          `black interval ${black.start.toFixed(3)}-${black.end.toFixed(3)} s`,
      );
    }
    const beforeSeconds = Math.max(0, Math.round(black.start * 1000 - RECORDING_FRAME_MS) / 1000);
    const before = beforeSeconds > 0 ? checkPlayerFrame(frameAt(beforeSeconds)) : first;
    if (before.problems.length === 0) {
      throw new RenderError(
        `lead-in cut ${black.end.toFixed(3)} s: the player was visible before the black interval (a blackout, not the lead-in): ` +
          `the frame at ${beforeSeconds.toFixed(3)} s, one recording frame before it, shows the player ` +
          `(title bar mean grey ${before.titleBar.toFixed(1)}, terminal ${before.terminal.toFixed(1)}): ${numbers}, delta ${deltaMs} ms; ` +
          `black interval ${black.start.toFixed(3)}-${black.end.toFixed(3)} s`,
      );
    }
  }
  return { cutSeconds: black.end, black, deltaMs, frame };
}

// The seek of the encode and of the frame check: one spelling, after -i
// in both. That the mp4 starts from the checked frame relies on the
// recording's 25 fps grid (Playwright writes -r 25). The encode's fps=30
// filter runs on the decoded stream before the output -ss trims it, puts
// each raw frame in the nearest 1/30 s slot, and of two raw frames in one
// slot keeps the later. Raw frames 40 ms apart never share a slot, so the
// mp4's first frame is the frame at the cut (checked with cuts 0.040 to
// 0.880 s). Frames closer than 1/30 s can: in a 50 fps clip cut at
// 0.860 s, the 0.860 and 0.880 s frames share slot 26, and the mp4 started
// from the 0.880 s frame, one raw frame after the checked one.
const seekArg = (seconds) => seconds.toFixed(3);

// detectLeadIn's detect() and frameAt() on the raw recording, with ffmpeg,
// each call killed after `timeoutMs`.
export function ffmpegLeadInProbes(ffmpeg, rawPath, timeoutMs = TOOL_TIMEOUT_MS) {
  return {
    detect: (filter) => run(ffmpeg, ['-hide_banner', '-nostats', '-i', rawPath, '-vf', filter, '-an', '-f', 'null', '-'], 'ffmpeg blackdetect', { timeoutMs }).stderr,
    frameAt: (seconds) =>
      run(
        ffmpeg,
        ['-hide_banner', '-v', 'error', '-i', rawPath, '-ss', seekArg(seconds), '-frames:v', '1', '-vf', `scale=${WIDTH}:${HEIGHT},format=gray`, '-an', '-f', 'rawvideo', '-'],
        'ffmpeg frame at the cut',
        { encoding: 'buffer', timeoutMs },
      ).stdout,
  };
}

// The recording must cover the whole timeline after the cut, to within
// one recording frame (the same RECORDING_FRAME_MS the late bound counts
// in). Throws a RenderError when it does not.
// Compared in whole milliseconds: in seconds, 3.28 - 0.8 + 0.04 is a hair
// under 2.52, and a recording exactly one frame short failed.
export function checkRecordingCovers({ rawSeconds, cutSeconds, totalMs }) {
  const availableMs = Math.round(rawSeconds * 1000) - Math.round(cutSeconds * 1000);
  if (availableMs + RECORDING_FRAME_MS < totalMs) {
    throw new RenderError(`the recording holds ${(availableMs / 1000).toFixed(3)} s after t0, the timeline needs ${(totalMs / 1000).toFixed(3)} s`);
  }
}

// The line every render logs for its lead-in cut.
export function leadInLine(lead, estimateMs) {
  return `lead-in cut ${lead.cutSeconds.toFixed(3)} s, page-clock estimate ${Math.round(estimateMs)} ms, delta ${lead.deltaMs} ms (late bound +${LEAD_IN_LATE_SLACK_MS} ms)`;
}

function probeDurationSeconds(ffprobe, file, timeoutMs) {
  // Playwright's webm carries no duration in its header: count the time of
  // the last packet instead.
  const r = run(ffprobe, ['-v', 'error', '-select_streams', 'v:0', '-show_entries', 'packet=pts_time', '-of', 'csv=p=0', file], 'ffprobe', { timeoutMs });
  const times = r.stdout.split('\n').map(Number).filter((x) => Number.isFinite(x) && x > 0);
  return times.length ? Math.max(...times) : 0;
}


function sha256(file) {
  return createHash('sha256').update(readFileSync(file)).digest('hex');
}

async function launchBrowser() {
  let playwright;
  try {
    playwright = await import('playwright');
  } catch (e) {
    throw new RenderError(`cannot load playwright (${printableName(String(e.code ?? e.message))}): run npm ci --ignore-scripts in scripts/demo`);
  }
  try {
    return await playwright.chromium.launch({ args: ['--force-color-profile=srgb', '--font-render-hinting=none'] });
  } catch (e) {
    throw new RenderError(
      `cannot launch Chromium for Playwright: ${printableName(String(e.message).split('\n')[0])}\n` +
        'install it with: npx playwright install --with-deps chromium (in scripts/demo)',
    );
  }
}

// The playback's deadline beyond the timeline's own length (the lead-in
// black of LEAD_IN_MS included in it): a playback that has not finished by
// then is given up and its browser closed.
export const PLAYBACK_SLACK_MS = 60_000;

// Settles like `promise`, unless it is still pending after `ms`: then it
// rejects with a RenderError(message) at once and calls onExpire() (which
// closes the browser; its own failure is ignored). The rejection comes
// before onExpire runs, so the error is the deadline's, not the one the
// closing causes in `promise`. The timer is cleared when either settles.
export function withDeadline(promise, ms, onExpire, message) {
  let timer;
  const expired = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(new RenderError(message));
      Promise.resolve()
        .then(onExpire)
        .catch(() => {});
    }, ms);
  });
  return Promise.race([promise, expired]).finally(() => clearTimeout(timer));
}

// Plays the records in the player and returns the raw recording's path
// (inside rawDir) with the page's report. The playback must finish within
// `deadlineMs` (withDeadline), else the browser is closed and the render
// fails.
async function record(records, rawDir, { deadlineMs, totalMs }) {
  const browser = await launchBrowser();
  try {
    const context = await browser.newContext({
      viewport: { width: WIDTH, height: HEIGHT },
      deviceScaleFactor: 1,
      colorScheme: 'dark',
      locale: 'en-US',
      timezoneId: 'UTC',
      recordVideo: { dir: rawDir, size: { width: WIDTH, height: HEIGHT } },
    });
    const blocked = [];
    await context.route('**/*', (route) => {
      const url = route.request().url();
      if (url.startsWith('file:')) return route.continue();
      blocked.push(url);
      return route.abort();
    });
    // Taken before newPage(): the recording cannot start earlier, so the
    // estimate below is an upper bound on t0 in the recording (detectLeadIn).
    const newPageCalledAt = Date.now();
    const page = await context.newPage();
    const pageErrors = [];
    page.on('pageerror', (e) => pageErrors.push(e.message));
    await page.goto(pathToFileURL(join(HERE, 'player.html')).href);
    await page.waitForFunction(() => typeof window.playTranscript === 'function' && typeof window.DemoTiming === 'object');
    const playback = page.evaluate(async (rs) => {
      const r = await window.playTranscript(rs);
      return { ...r, t0Epoch: performance.timeOrigin + r.t0, done: window.__demoDone };
    }, records);
    const report = await withDeadline(
      playback,
      deadlineMs,
      () => browser.close(),
      `the playback did not finish within ${(deadlineMs / 1000).toFixed(3)} s (a timeline of ${(totalMs / 1000).toFixed(3)} s): the browser was closed`,
    );
    const video = page.video();
    await context.close();
    const rawPath = await video.path();
    if (pageErrors.length) throw new RenderError(`the player threw: ${pageErrors.join('; ')}`);
    if (blocked.length) throw new RenderError(`the player tried to reach the network: ${blocked.join(', ')}`);
    if (report.done !== true) throw new RenderError('the player did not set window.__demoDone');
    return { rawPath, report, leadInEstimateMs: report.t0Epoch - newPageCalledAt };
  } finally {
    await browser.close();
  }
}

// The opening caption (§6.4): a commit is 7 to 12 lower-case hex digits.
export const COMMIT = /^[0-9a-f]{7,12}$/;
const COMMIT_RULE = '--commit takes a short commit SHA, 7 to 12 lower-case hex digits (the value given is not shown)';

// The opening caption's text: `<milestone id> at commit <sha>`, or for a
// single transcript, which has no milestone id, the fixed `Demo
// walk-through at commit <sha>` (never anything taken from a path).
export function openingText({ milestone = null, commit }) {
  if (typeof commit !== 'string' || !COMMIT.test(commit)) throw new RenderError(COMMIT_RULE);
  return `${milestone ?? 'Demo walk-through'} at commit ${commit}`;
}

// Validates the opening caption as it is played: alone, and in a pair
// window with the stream's first record, with every rule of
// transcript.mjs and the secret values. The two are checked as a
// two-record transcript: the opening as a caption at step 0 and the first
// record's text (and allow marker) as a note at step 1, a type with no rule
// of its own, so that a chapter can stand second. The first record was
// already valid alone, so every error is the opening's. Throws a
// RenderError with every message, under `label`; no message holds a text.
export function checkOpening(text, first, { secrets = new Map(), label }) {
  const lines = [JSON.stringify({ step: 0, type: 'caption', text })];
  if (first) lines.push(JSON.stringify(first.allow ? { step: 1, type: 'note', text: first.text, allow: first.allow } : { step: 1, type: 'note', text: first.text }));
  const bytes = Buffer.from(lines.map((l) => `${l}\n`).join(''), 'utf8');
  const { errors } = validateTranscript(bytes, { secrets, lineLabel: (n) => (n === 1 ? 'the opening caption' : 'step 0') });
  if (errors.length) throw new RenderError(errors.map((e) => `${label}: the opening caption (--commit): ${e.message}`).join('\n'));
}

// The stream as played: the opening caption (a caption with no step)
// before the records when `opening` is a text, checked first
// (checkOpening); the records alone otherwise.
export function playedStream(records, opening, { secrets, label }) {
  if (opening === null) return records;
  checkOpening(opening, records[0], { secrets, label });
  return [{ type: 'caption', text: opening }, ...records];
}

// The ffmpeg FFMETADATA1 file of the chapters (timing.chapterCues of the
// played stream, so chapter 1 covers the opening): one [CHAPTER] block
// each, in milliseconds, its title escaped (escapeFfmetadata). No global
// tag: with -map_metadata 1 nothing but the chapters reaches the mp4.
export function chaptersMetadata(played) {
  const lines = [';FFMETADATA1'];
  for (const c of timing.chapterCues(played)) {
    lines.push('[CHAPTER]', 'TIMEBASE=1/1000', `START=${c.startMs}`, `END=${c.endMs}`, `title=${escapeFfmetadata(c.text)}`);
  }
  return `${lines.join('\n')}\n`;
}

// A value in an FFMETADATA1 file: `\`, `=`, `;` and `#` escaped with a
// backslash. A line break cannot be in a title (transcript.mjs refuses
// it), and is refused here too rather than written. Nor can a final
// backslash (transcript.mjs refuses it too): ffmpeg 6.1.1's reader joins
// the next line to a line that ends in one, escaped or not, so the title
// would swallow the next chapter's block (checked: the first title lost,
// or the last one ending in a line feed).
export function escapeFfmetadata(text) {
  if (/[\r\n]/.test(text)) throw new RenderError('a chapter title holds a line break');
  if (text.endsWith('\\')) throw new RenderError('a chapter title ends in a backslash, which ffmpeg would join to the next line');
  return text.replace(/[\\=;#]/g, (c) => `\\${c}`);
}

// A chapter time of an ffprobe report in ms: `value` in `timeBase`
// ("1/1000"), exactly when it is a whole millisecond, else the fraction
// (never equal to a cue's whole millisecond, so the check fails and its
// message shows how far off it is); NaN only when it cannot be read (the
// value not a safe integer, or the time base not two positive integers
// joined by a slash).
function probedMs(value, timeBase) {
  const m = /^([1-9][0-9]*)\/([1-9][0-9]*)$/.exec(String(timeBase));
  if (!m || !Number.isSafeInteger(value)) return NaN;
  const scaled = BigInt(value) * 1000n * BigInt(m[1]);
  const den = BigInt(m[2]);
  return scaled % den === 0n ? Number(scaled / den) : Number(scaled) / Number(den);
}

// After the encode (§6.6 on every render, not only in the e2e test): the
// mp4's chapters, as ffprobe reads them, must be timing.chapterCues of the
// played stream exactly: as many, each start and end to the millisecond,
// each title. A shifted chapter (the -itsoffset correction wrong for this
// ffmpeg) or a lost or joined title fails the render. The messages name
// chapters by number, never a title.
export function checkMp4Chapters(ffprobe, mp4, played, timeoutMs = TOOL_TIMEOUT_MS) {
  const r = run(ffprobe, ['-v', 'error', '-show_chapters', '-of', 'json', mp4], 'ffprobe', { timeoutMs });
  let chapters;
  try {
    chapters = JSON.parse(r.stdout).chapters;
  } catch {
    chapters = undefined;
  }
  if (!Array.isArray(chapters)) throw new RenderError('ffprobe gave no chapter list for the mp4');
  const expected = timing.chapterCues(played);
  const problems = [];
  if (chapters.length !== expected.length) problems.push(`the mp4 has ${chapters.length} chapter(s), the timeline ${expected.length}`);
  else {
    const at = (ms) => (Number.isNaN(ms) ? 'an unreadable time' : `${ms} ms`);
    expected.forEach((cue, i) => {
      const c = chapters[i] ?? {};
      const start = probedMs(c.start, c.time_base);
      const end = probedMs(c.end, c.time_base);
      if (start !== cue.startMs) problems.push(`chapter ${i + 1} starts at ${at(start)}, not ${cue.startMs} ms`);
      if (end !== cue.endMs) problems.push(`chapter ${i + 1} ends at ${at(end)}, not ${cue.endMs} ms`);
      if (c.tags?.title !== cue.text) problems.push(`chapter ${i + 1} has another title`);
    });
  }
  if (problems.length) throw new RenderError(`the mp4 chapters differ from the timeline's: ${problems.join('; ')}`);
}

// The encode: the raw recording from the cut, for the timeline's length,
// with the chapters of `metadata`. The seek is an output option (after the
// last -i), as in ffmpegLeadInProbes. ffmpeg moves an input's chapters by
// the output's start (-ss) when it copies them, so the metadata input is
// offset by the same time (-itsoffset): the chapters keep the timeline's
// times. -map_metadata 1 takes the (empty) global metadata of the
// FFMETADATA1 file instead of the recording's, and -map_metadata:s -1
// drops every stream's metadata (else the recording's stream title and
// handler name reach the mp4's track; checked with ffmpeg 6.1.1).
export function encodeArgs({ rawPath, metadata, cutSeconds, totalMs, out }) {
  return [
    '-hide_banner', '-nostats', '-n',
    '-i', rawPath,
    '-itsoffset', seekArg(cutSeconds), '-f', 'ffmetadata', '-i', metadata,
    '-ss', seekArg(cutSeconds),
    '-t', (totalMs / 1000).toFixed(3),
    '-map', '0:v:0',
    '-vf', `fps=${FPS},scale=${WIDTH}:${HEIGHT}:flags=bicubic,format=yuv420p`,
    '-an',
    '-c:v', 'libx264', '-preset', 'medium', '-crf', '20', '-pix_fmt', 'yuv420p', '-g', String(FPS * 2),
    '-map_metadata', '1', '-map_metadata:s', '-1', '-map_chapters', '1', '-fflags', '+bitexact', '-flags:v', '+bitexact',
    '-movflags', '+faststart',
    out,
  ];
}

// The files of a render besides the mp4, as name -> bytes, from the
// snapshot only (never from an input path): the captions VTT and the
// transcript (the single transcript's bytes, or the joined stream); the
// chapters VTT whenever the stream has a chapter (a milestone always, a
// single transcript with one at step 0), as the mp4 then has chapters; and
// for a milestone (`manifestBytes` given) the manifest's bytes.
export function streamOutputs({ name, transcriptBytes, played, manifestBytes = null }) {
  const files = new Map([[`${name}.vtt`, Buffer.from(toVtt(played), 'utf8')]]);
  if (played.some((r) => r.type === 'chapter')) files.set(`${name}.chapters.vtt`, Buffer.from(toChaptersVtt(played), 'utf8'));
  files.set(`${name}.transcript.jsonl`, Buffer.from(transcriptBytes));
  if (manifestBytes !== null) files.set(`${name}.milestone.json`, Buffer.from(manifestBytes));
  return files;
}

// Creates the --out directory; an error names it through printableName.
export function makeOutDir(outDir) {
  try {
    mkdirSync(outDir, { recursive: true });
  } catch (e) {
    throw new RenderError(`--out ${printableName(outDir)}: cannot create: ${e.code ?? 'error'}`);
  }
}

// The log line that lists the published files, each through printableName.
export function wroteLine(paths) {
  return `wrote ${paths.map(printableName).join(', ')}`;
}

export const SUMS = 'SHA256SUMS';
// A name SHA256SUMS may list, and a single transcript's output name: no
// character sha256sum would escape, no leading dot or dash.
export const PLAIN_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
// SHA256SUMS lists a few files per milestone: a larger one is not ours.
export const MAX_SUMS_BYTES = 1024 * 1024;

// Parses SHA256SUMS strictly: `<64 lower-case hex>  <plain name>` lines,
// each ended by a line feed, the names strictly ascending (sorted, none
// twice). Returns [{ hash, name }]. Throws a RenderError naming the first
// bad line by its number, never its text, under `shown`.
export function parseSums(text, shown) {
  if (text === '') return [];
  if (!text.endsWith('\n')) throw new RenderError(`${shown}: no final line feed: not a file this renderer wrote`);
  const entries = [];
  text
    .slice(0, -1)
    .split('\n')
    .forEach((line, i) => {
      const m = /^([0-9a-f]{64}) {2}([A-Za-z0-9][A-Za-z0-9._-]*)$/.exec(line);
      if (!m) throw new RenderError(`${shown}: line ${i + 1} is not "<64 lower-case hex digits>  <plain file name>"`);
      if (entries.length && !(entries[entries.length - 1].name < m[2])) throw new RenderError(`${shown}: line ${i + 1}: the names are not sorted, or one is listed twice`);
      entries.push({ hash: m[1], name: m[2] });
    });
  return entries;
}

// The entries of outDir's SHA256SUMS ([] when there is none), read without
// following a link and parsed strictly.
export function readSums(outDir) {
  const path = join(outDir, SUMS);
  const shown = `--out ${printableName(path)}`;
  let bytes;
  try {
    bytes = readNoFollow(path, MAX_SUMS_BYTES);
  } catch (e) {
    if (e.code === 'ENOENT') return [];
    throw new RenderError(`${shown}: cannot read: ${e.code ?? 'error'}`);
  }
  return parseSums(bytes.toString('utf8'), shown);
}

// The pre-check of a render's output `names` (§6.5 step 1): none exists in
// outDir (lstat: a link counts, even a dangling one), and SHA256SUMS, if
// any, parses strictly and lists none of them. Nothing else in outDir is
// looked at.
export function precheckOutputs(outDir, names) {
  const problems = [];
  for (const name of names) {
    try {
      lstatSync(join(outDir, name));
      problems.push(`${name} already exists`);
    } catch (e) {
      if (e.code !== 'ENOENT') problems.push(`${name} cannot be checked (${e.code ?? 'error'})`);
    }
  }
  // SHA256SUMS is read once the names are clear, so a directory that
  // cannot be read is reported by its names first.
  if (problems.length === 0) for (const { name } of readSums(outDir)) if (names.includes(name)) problems.push(`${SUMS} already lists ${name}`);
  if (problems.length) {
    throw new RenderError(`--out ${printableName(outDir)}: ${problems.join('; ')}: a render never replaces a published file (render into a fresh directory)`);
  }
}

// An error of a publication step, named without Node's message (which
// holds the raw path).
const publishError = (outDir, what, e) => (e instanceof RenderError ? e : new RenderError(`--out ${printableName(outDir)}: ${what}: ${e.code ?? 'error'}`));

// Staged publication (§6.5) of the files `names` into outDir. The
// pre-check (precheckOutputs), then `produce(stagingDir)`, which must write
// every one of `names` into a fresh staging directory inside outDir (so a
// link stays on one file system), and whose result is returned as
// `produced`. Then each file is linked into outDir, which never replaces a
// file (a name that appeared since the pre-check fails), and its staged
// copy unlinked; then SHA256SUMS, read again strictly, is rewritten as its
// old lines plus one per published file, sorted by name, through a
// temporary file in the staging directory and a rename. On any failure,
// the files already linked in are removed again, SHA256SUMS is left as it
// was, and the staging directory is deleted (it is in every case).
// `hooks.beforeSums` is a test hook, called after the files are linked in.
export async function publishStaged({ outDir, names, produce, hooks = {} }) {
  makeOutDir(outDir);
  precheckOutputs(outDir, names);
  let staging;
  try {
    staging = mkdtempSync(join(outDir, '.staging-'));
  } catch (e) {
    throw publishError(outDir, 'cannot create a staging directory', e);
  }
  const linked = [];
  try {
    const produced = await produce(staging);
    const fresh = [];
    try {
      for (const name of names) {
        const st = lstatSync(join(staging, name));
        if (!st.isFile()) throw new RenderError(`--out ${printableName(outDir)}: the render staged ${name} as something other than a regular file`);
        fresh.push({ hash: sha256(join(staging, name)), name });
      }
      for (const name of names) {
        try {
          linkSync(join(staging, name), join(outDir, name));
        } catch (e) {
          throw e.code === 'EEXIST' ? new RenderError(`--out ${printableName(outDir)}: ${name} appeared since the pre-check: not replaced, nothing published`) : e;
        }
        linked.push(name);
        unlinkSync(join(staging, name));
      }
      hooks.beforeSums?.();
      const old = readSums(outDir);
      const listed = old.filter((e) => names.includes(e.name)).map((e) => e.name);
      if (listed.length) throw new RenderError(`--out ${printableName(outDir)}: ${SUMS} lists ${listed.join(', ')} since the pre-check: nothing published`);
      const merged = [...old, ...fresh].sort((a, b) => (a.name < b.name ? -1 : 1));
      const temporary = join(staging, SUMS);
      writeFileSync(temporary, merged.map((e) => `${e.hash}  ${e.name}\n`).join(''));
      renameSync(temporary, join(outDir, SUMS));
    } catch (e) {
      throw publishError(outDir, 'cannot publish', e);
    }
    return { produced, paths: names.map((n) => join(outDir, n)), sums: join(outDir, SUMS) };
  } catch (e) {
    for (const name of linked) {
      try {
        unlinkSync(join(outDir, name));
      } catch {
        // Already gone: nothing to roll back.
      }
    }
    throw e;
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}

// DEMO_KEEP_RAW=<dir>: copies the raw recording directory of a failed
// render into `dest` (render passes <dir>/<name>). Never throws, so a
// failed copy cannot replace the render's own error: returns a line saying
// what happened. A render that failed before the browser wrote a recording
// (an empty or missing raw directory) keeps nothing and does not create
// `dest`; a raw directory that cannot be read is reported as such, never as
// an empty one.
export function keepRawRecording(rawDir, dest) {
  let written;
  try {
    written = readdirSync(rawDir);
  } catch (e) {
    if (e.code !== 'ENOENT') return `DEMO_KEEP_RAW: could not read the raw recording directory (${e.code ?? 'error'}), nothing kept`;
    written = [];
  }
  if (written.length === 0) return 'DEMO_KEEP_RAW: no raw recording was written, nothing kept';
  try {
    mkdirSync(dest, { recursive: true });
    cpSync(rawDir, dest, { recursive: true });
    return `kept the raw recording in ${printableName(dest)}`;
  } catch (e) {
    return `DEMO_KEEP_RAW: could not keep the raw recording in ${printableName(dest)} (${e.code ?? 'error'})`;
  }
}

// Reads the transcript once (render's snapshot). A read error names the
// file by `label`, not by the raw path Node's own message would print.
export function readSnapshot(path, label) {
  try {
    return readFileSync(path);
  } catch (e) {
    throw new RenderError(`${label}: cannot read: ${e.code ?? 'error'}`);
  }
}

// A single transcript's output name (outputName) must be plain
// (PLAIN_NAME, so SHA256SUMS can list it) and match no secret rule or
// value, since it is printed and published.
export function checkOutputName(name, label, secrets) {
  if (!PLAIN_NAME.test(name) || argumentLabel(name, 0, secrets) !== name) {
    throw new RenderError(`${label}: the output name taken from the file name is not plain (letters, digits, '.', '_' and '-', not first '.' or '-') or matches a secret rule or value: rename the file`);
  }
}

// Records, ffmpeg-encodes and publishes one played stream (publishStaged):
// `name` names the outputs, `files` the outputs besides the mp4
// (streamOutputs). The tools were found (requireTools) and every input was
// validated before this is called.
async function renderStream({ name, played, files, outDir, tools, env, log, warn, playbackDeadlineMs }) {
  const { ffmpeg, ffprobe } = tools;
  const timeline = timing.buildTimeline(played);
  const totalMs = timing.totalMs(timeline);
  const mediaTimeoutMs = toolTimeoutMs(totalMs);
  const mp4 = `${name}.mp4`;
  const names = [mp4, ...files.keys()];
  const rawDir = mkdtempSync(join(tmpdir(), 'skyoauth-demo-raw-'));
  try {
    const { produced, paths, sums } = await publishStaged({
      outDir,
      names,
      produce: async (staging) => {
        const { rawPath, report, leadInEstimateMs } = await record(played, rawDir, { deadlineMs: playbackDeadlineMs ?? totalMs + PLAYBACK_SLACK_MS, totalMs });
        const drift = Math.max(0, ...report.events.map((e) => Math.abs(e.actualMs - e.plannedMs)));
        if (drift > MAX_DRIFT_MS) throw new RenderError(`the player ran ${Math.round(drift)} ms off its schedule (cap ${MAX_DRIFT_MS} ms)`);

        // The player's frames are never black (its light title bar alone is
        // over 2 % of the picture), so when the recording started before t0,
        // however late within the lead-in, the end of its black interval is t0.
        // When it started at or after t0 it holds none of the lead-in.
        // detectLeadIn fails a cut whose frame is not the player, or whose
        // black follows a visible player (at frame 0 or just before the black),
        // and a cut past the page clock's late bound. Not detected: a black
        // start-up frame followed directly by the player, or a blank frame
        // between the player and a blackout (with frame 0 not the player).
        const rawSeconds = probeDurationSeconds(ffprobe, rawPath, mediaTimeoutMs);
        let lead;
        try {
          lead = detectLeadIn({ estimateMs: leadInEstimateMs, ...ffmpegLeadInProbes(ffmpeg, rawPath, mediaTimeoutMs) });
        } catch (detectError) {
          if (detectError instanceof RenderError) detectError.message += ` (raw recording ${rawSeconds.toFixed(3)} s)`;
          throw detectError;
        }
        const leadIn = lead.cutSeconds;
        log(`render: ${leadInLine(lead, leadInEstimateMs)}`);
        checkRecordingCovers({ rawSeconds, cutSeconds: leadIn, totalMs });

        try {
          const metadata = join(staging, 'chapters.ffmetadata');
          writeFileSync(metadata, chaptersMetadata(played));
          run(ffmpeg, encodeArgs({ rawPath, metadata, cutSeconds: leadIn, totalMs, out: join(staging, mp4) }), 'ffmpeg encode', { timeoutMs: mediaTimeoutMs });
          checkMp4Chapters(ffprobe, join(staging, mp4), played, mediaTimeoutMs);
          unlinkSync(metadata);
          for (const [file, bytes] of files) writeFileSync(join(staging, file), bytes);
        } catch (e) {
          throw publishError(outDir, 'cannot write', e);
        }
        return { lead, leadInEstimateMs, drift };
      },
    });
    const { lead, leadInEstimateMs, drift } = produced;
    const at = (file) => join(outDir, file);
    const result = {
      name,
      mp4: at(mp4),
      vtt: at(`${name}.vtt`),
      transcript: at(`${name}.transcript.jsonl`),
      ...(files.has(`${name}.chapters.vtt`) ? { chaptersVtt: at(`${name}.chapters.vtt`) } : {}),
      ...(files.has(`${name}.milestone.json`) ? { manifest: at(`${name}.milestone.json`) } : {}),
      sums,
      totalMs,
      leadInSeconds: lead.cutSeconds,
      leadInEstimateMs: Math.round(leadInEstimateMs),
      leadInDeltaMs: lead.deltaMs,
      // Mean grey of the title bar and the terminal in the frame at the cut.
      leadInFrame: { titleBar: lead.frame.titleBar, terminal: lead.frame.terminal },
      maxDriftMs: Math.round(drift),
      captions: played.filter((r) => r.type === 'caption').length,
      chapters: played.filter((r) => r.type === 'chapter').length,
      opening: timing.isOpening(played[0]) ? played[0].text : null,
    };
    log(
      `render: ${played.length} records, timeline ${totalMs} ms, ${result.captions} captions, ${result.chapters} chapters${result.opening === null ? '' : ', an opening caption'}; ` +
        `lead-in black ${lead.black.start.toFixed(3)}-${lead.black.end.toFixed(3)} s; ` +
        `max step drift ${result.maxDriftMs} ms`,
    );
    log(`render: ${wroteLine([...paths, sums])}`);
    return result;
  } catch (e) {
    // DEMO_KEEP_RAW=<dir> keeps the raw recording of a failed render in
    // <dir>/<name>/; the render's error is thrown whether or not that copy
    // works.
    if (env.DEMO_KEEP_RAW) warn(`render: ${keepRawRecording(rawDir, join(env.DEMO_KEEP_RAW, name))}`);
    throw e;
  } finally {
    rmSync(rawDir, { recursive: true, force: true });
  }
}

// The options of render() and renderMilestone(): `secrets` (a Map,
// configuredSecrets), or `secretEnv` and `secretFiles`; `commit` (the opening
// caption); `argument` (the path's 0-based place among the CLI's paths, for
// its label); `env`, `log`, `warn`; `playbackDeadlineMs`, a test hook that
// replaces the playback deadline.
function optionsOf(options) {
  const { secretEnv = [], secretFiles = [], commit, argument = 0, env = process.env, log = console.log, warn = console.error, playbackDeadlineMs } = options;
  return { secrets: options.secrets ?? configuredSecrets(secretEnv, secretFiles, env), commit, argument, env, log, warn, playbackDeadlineMs };
}

// Everything of a single transcript's render that needs no tool: the one
// read, the checks (the transcript, its output name, the opening as
// played) and what would be played and published. Returns { name, label,
// played, files }.
export function prepareTranscript(transcriptPath, options = {}) {
  const { secrets, commit, argument } = optionsOf(options);
  // The one read of the transcript: validation, playback, the captions, the
  // published copy and its checksum all use this snapshot, so a file
  // changed during the render cannot publish unchecked bytes.
  // `label` is how messages name the transcript (argumentLabel): printable
  // (control, bidirectional and invisible characters escaped), and
  // `<argument N>` when it matches a secret rule or value; never the raw
  // path.
  const label = argumentLabel(transcriptPath, argument, secrets);
  const bytes = readSnapshot(transcriptPath, label);
  const records = recordsFromBytes(bytes, label, { secrets });
  const name = outputName(transcriptPath);
  checkOutputName(name, label, secrets);
  const played = playedStream(records, commit === undefined ? null : openingText({ commit }), { secrets, label });
  return { name, label, played, files: streamOutputs({ name, transcriptBytes: bytes, played }) };
}

// Everything of a milestone's render that needs no tool (§6.5):
// checkMilestone checks the directory with every rule (its label:
// argumentLabel, as for a transcript) and reads it once; the joined stream
// it validated and the manifest bytes it parsed are what is played and
// published, under the lower case of the validated milestone id. Then the
// opening as played. Returns { name, label, milestone, played, files }.
export function prepareMilestone(dir, options = {}) {
  const { secrets, commit, argument } = optionsOf(options);
  const label = argumentLabel(dir, argument, secrets);
  const checked = checkMilestone(dir, { secrets, argument, label });
  if (checked.problems.length || checked.joined === null) {
    const lines = checked.problems.map((p) => (p.line === null ? `${p.path}: ${p.message}` : `${p.path}:${p.line}: ${p.message}`));
    throw new RenderError([...lines, ...checked.notes].join('\n') || `${label}: the milestone was not checked`);
  }
  const name = checked.milestone.toLowerCase();
  const transcriptBytes = Buffer.from(checked.joined.map((r) => `${JSON.stringify(r)}\n`).join(''), 'utf8');
  const played = playedStream(checked.joined, commit === undefined ? null : openingText({ milestone: checked.milestone, commit }), { secrets, label });
  return { name, label, milestone: checked.milestone, played, files: streamOutputs({ name, transcriptBytes, played, manifestBytes: checked.manifestBytes }) };
}

// Renders one transcript (the single-transcript mode): every check first
// (prepareTranscript), then the tools, the recording and the staged
// publication. Options: optionsOf.
export async function render(transcriptPath, outDir, options = {}) {
  const o = optionsOf(options);
  const { name, played, files } = prepareTranscript(transcriptPath, o);
  const tools = requireTools(o.env);
  return renderStream({ name, played, files, outDir, tools, ...o });
}

// Renders one milestone directory: every check first (prepareMilestone),
// then as render().
export async function renderMilestone(dir, outDir, options = {}) {
  const o = optionsOf(options);
  const { name, label, milestone, played, files } = prepareMilestone(dir, o);
  const tools = requireTools(o.env);
  o.log(`render: milestone ${milestone} (${label}), chapters ${played.filter((r) => r.type === 'chapter').length}`);
  return renderStream({ name, played, files, outDir, tools, ...o });
}

// A failure's message as main prints it: each line printable (an error
// from a tool or the browser can hold any character).
function printableMessage(e) {
  return String(e.message).split('\n').map(printableName).join('\n');
}

const USAGE = [
  'usage: node scripts/demo/render.mjs <transcript.jsonl> --out <dir> [--commit SHA] [--secret-env NAME]... [--secret-file PATH]...',
  '       node scripts/demo/render.mjs --milestone <dir>... --out <dir> [--commit SHA] [--secret-env NAME]... [--secret-file PATH]...',
].join('\n');

// The CLI. Exit 0 when everything rendered, 1 when a render failed (with
// --milestone, after every directory was tried, with the list of the
// failed ones), 2 on a usage error.
export async function main(argv, { env = process.env, log = console.log, warn = console.error } = {}) {
  const usage = (message) => {
    warn(`render: ${message}\n${USAGE}`);
    return 2;
  };
  let out;
  let commit;
  let milestones = false;
  const positional = [];
  const secretEnv = [];
  const secretFiles = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--out' && i + 1 < argv.length) out = argv[++i];
    else if (a === '--commit' && i + 1 < argv.length) {
      if (commit !== undefined) return usage('--commit is given twice');
      commit = argv[++i];
    } else if (a === '--milestone') milestones = true;
    else if (a === '--secret-env' && i + 1 < argv.length) secretEnv.push(argv[++i]);
    else if (a === '--secret-file' && i + 1 < argv.length) secretFiles.push(resolve(argv[++i]));
    else if (a === '-h' || a === '--help') {
      log(USAGE);
      return 0;
    } else if (!a.startsWith('--')) positional.push(a);
    else return usage(`unexpected argument ${printableName(JSON.stringify(a))}`);
  }
  // A single transcript takes one path; --milestone any number.
  if (!milestones && positional.length > 1) return usage(`unexpected argument ${printableName(JSON.stringify(positional[1]))}`);
  if (commit !== undefined && !COMMIT.test(commit)) return usage(COMMIT_RULE);
  if (milestones && positional.length === 0) return usage('--milestone needs a milestone directory (an empty list is refused, so a glob that matched nothing fails)');
  if (positional.length === 0 || !out) return usage(`${milestones ? 'a milestone directory' : 'a transcript'} and --out are required`);
  let secrets;
  try {
    secrets = configuredSecrets(secretEnv, secretFiles, env);
  } catch (e) {
    return usage(e.message);
  }
  const options = { secrets, commit, env, log, warn };
  if (!milestones) {
    try {
      await render(resolve(positional[0]), resolve(out), options);
      return 0;
    } catch (e) {
      warn(`render: ${printableMessage(e)}`);
      return 1;
    }
  }
  // Every milestone is rendered, a failed one does not stop the next
  // (§6.10 decision 1), and the failures are listed at the end.
  const failed = [];
  for (const [i, dir] of positional.entries()) {
    try {
      await renderMilestone(dir, resolve(out), { ...options, argument: i });
    } catch (e) {
      warn(`render: ${printableMessage(e)}`);
      failed.push(argumentLabel(dir, i, secrets));
    }
  }
  if (failed.length) {
    warn(`render: ${failed.length} of ${positional.length} milestone(s) failed: ${failed.join(', ')}`);
    return 1;
  }
  return 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  process.exitCode = await main(process.argv.slice(2));
}
