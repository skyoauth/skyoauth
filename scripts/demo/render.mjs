#!/usr/bin/env node
// Renders a demo transcript to a video (docs/proposals/demo-walkthroughs.md
// §2 "Rendering").
//
//   node scripts/demo/render.mjs <transcript.jsonl> --out <dir> [--secret-env NAME]... [--secret-file PATH]...
//
// Writes into <dir>, for <name>.transcript.jsonl or <name>.jsonl:
//   <name>.mp4               H.264, yuv420p, 1280x720, 30 fps, no audio, faststart
//   <name>.vtt               WebVTT captions (timing.js, as the player shows them)
//   <name>.transcript.jsonl  a byte copy of the transcript
//   SHA256SUMS               sha256sum -c format over the three files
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
// difference. More than one black interval is ambiguous, the cut must
// not be later than that estimate by more than two recording frames, and
// the frame at the cut must show the player, its light title bar over its
// dark terminal (detectLeadIn); otherwise the render fails with every
// number. During the lead-in the player repaints a 4px corner square in two shades that
// blackdetect counts as black, so the screencast keeps receiving black
// frames (twice locally, before that repaint existed, a render found no
// black interval at all), and stops LEAD_IN_QUIET_MS before t0: a
// screencast busy with that repaint delivered the t0 frame late and the
// cut with it (see the README). DEMO_KEEP_RAW=<dir> keeps the raw
// recording of a failed render for inspection; a copy that fails is
// reported on stderr and never replaces the render's own error.
//
// Missing ffmpeg, ffprobe or browser is an error (exit 1), never a skip.
// FFMPEG and FFPROBE override the binaries' paths.

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import timing from './timing.js';
import { argumentLabel, configuredSecrets, printableName, recordsFromBytes } from './transcript.mjs';
import { toVtt } from './vtt.mjs';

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

// Runs a tool. Its messages print the command, its arguments (an argument
// can be an --out path) and each line of its stderr tail (ffmpeg echoes its
// paths) through printableName.
export function run(cmd, args, what, { encoding = 'utf8' } = {}) {
  const r = spawnSync(cmd, args, { encoding, maxBuffer: 64 * 1024 * 1024 });
  if (r.error) {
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

// detectLeadIn's detect() and frameAt() on the raw recording, with ffmpeg.
export function ffmpegLeadInProbes(ffmpeg, rawPath) {
  return {
    detect: (filter) => run(ffmpeg, ['-hide_banner', '-nostats', '-i', rawPath, '-vf', filter, '-an', '-f', 'null', '-'], 'ffmpeg blackdetect').stderr,
    frameAt: (seconds) =>
      run(
        ffmpeg,
        ['-hide_banner', '-v', 'error', '-i', rawPath, '-ss', seekArg(seconds), '-frames:v', '1', '-vf', `scale=${WIDTH}:${HEIGHT},format=gray`, '-an', '-f', 'rawvideo', '-'],
        'ffmpeg frame at the cut',
        { encoding: 'buffer' },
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

function probeDurationSeconds(ffprobe, file) {
  // Playwright's webm carries no duration in its header: count the time of
  // the last packet instead.
  const r = run(ffprobe, ['-v', 'error', '-select_streams', 'v:0', '-show_entries', 'packet=pts_time', '-of', 'csv=p=0', file], 'ffprobe');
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

// Plays the records in the player and returns the raw recording's path
// (inside rawDir) with the page's report.
async function record(records, rawDir) {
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
    const report = await page.evaluate(async (rs) => {
      const r = await window.playTranscript(rs);
      return { ...r, t0Epoch: performance.timeOrigin + r.t0, done: window.__demoDone };
    }, records);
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

// Writes the VTT, the transcript copy and SHA256SUMS beside <name>.mp4 in
// outDir, from the snapshot `bytes` and its `records` (never from the input
// path). Returns the four paths.
// A write error names outDir through printableName, never as Node's own
// message (which holds the raw path).
export function publishFiles({ outDir, name, bytes, records }) {
  const mp4 = `${name}.mp4`;
  const vtt = `${name}.vtt`;
  const copy = `${name}.transcript.jsonl`;
  try {
    writeFileSync(join(outDir, vtt), toVtt(records));
    writeFileSync(join(outDir, copy), bytes);
    const sums = [copy, mp4, vtt].sort().map((f) => `${sha256(join(outDir, f))}  ${f}\n`).join('');
    writeFileSync(join(outDir, 'SHA256SUMS'), sums);
  } catch (e) {
    throw new RenderError(`--out ${printableName(outDir)}: cannot write: ${e.code ?? 'error'}`);
  }
  return { mp4: join(outDir, mp4), vtt: join(outDir, vtt), transcript: join(outDir, copy), sums: join(outDir, 'SHA256SUMS') };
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
export function wroteLine(files) {
  return `wrote ${[files.mp4, files.vtt, files.transcript, files.sums].map(printableName).join(', ')}`;
}

// DEMO_KEEP_RAW=<dir>: copies the raw recording directory of a failed
// render into `dest`. Never throws, so a failed copy cannot replace the
// render's own error: returns a line saying what happened. A render that
// failed before the browser wrote a recording (an empty or missing raw
// directory) keeps nothing and does not create `dest`; a raw directory
// that cannot be read is reported as such, never as an empty one.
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

// Chapters are played by the player and timed by timing.js, but render()
// does not yet build the milestone video (the chapter metadata, the joined
// stream, check-milestone): until it does, a transcript with a chapter record
// is refused rather than rendered as a plain video. Chapters PR 3 removes
// this guard when render() calls checkMilestone.
export function refuseChapters(records) {
  if (records.some((r) => r.type === 'chapter')) {
    throw new RenderError('this transcript has a chapter record: chapters are not rendered yet (render a milestone with --milestone once it exists)');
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

export async function render(transcriptPath, outDir, { secretEnv = [], secretFiles = [], env = process.env, log = console.log, warn = console.error } = {}) {
  // As transcript.mjs main (configuredSecrets): a --secret-env error prints
  // no configured value, a --secret-file error none configured before it.
  // The transcript path is printed as argumentLabel names it (`<argument 1>`
  // when it matches a secret rule or value).
  const secrets = configuredSecrets(secretEnv, secretFiles, env);
  // The one read of the transcript: validation, playback, the captions, the
  // published copy and its checksum all use this snapshot, so a file
  // changed during the render cannot publish unchecked bytes.
  // `label` is how messages name the transcript: argumentLabel (printable,
  // and `<argument 1>` when the path matches a secret rule or value).
  const label = argumentLabel(transcriptPath, 0, secrets);
  const bytes = readSnapshot(transcriptPath, label);
  const records = recordsFromBytes(bytes, label, { secrets });
  refuseChapters(records);
  const { ffmpeg, ffprobe } = requireTools(env);
  const timeline = timing.buildTimeline(records);
  const totalMs = timing.totalMs(timeline);

  const rawDir = mkdtempSync(join(tmpdir(), 'skyoauth-demo-raw-'));
  try {
    const { rawPath, report, leadInEstimateMs } = await record(records, rawDir);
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
    const rawSeconds = probeDurationSeconds(ffprobe, rawPath);
    let lead;
    try {
      lead = detectLeadIn({ estimateMs: leadInEstimateMs, ...ffmpegLeadInProbes(ffmpeg, rawPath) });
    } catch (detectError) {
      if (detectError instanceof RenderError) detectError.message += ` (raw recording ${rawSeconds.toFixed(3)} s)`;
      throw detectError;
    }
    const { black } = lead;
    const leadIn = lead.cutSeconds;
    log(`render: ${leadInLine(lead, leadInEstimateMs)}`);
    checkRecordingCovers({ rawSeconds, cutSeconds: leadIn, totalMs });

    makeOutDir(outDir);
    const name = outputName(transcriptPath);
    const mp4 = `${name}.mp4`;
    run(
      ffmpeg,
      [
        '-hide_banner', '-nostats', '-y',
        '-i', rawPath,
        '-ss', seekArg(leadIn),
        '-t', (totalMs / 1000).toFixed(3),
        '-vf', `fps=${FPS},scale=${WIDTH}:${HEIGHT}:flags=bicubic,format=yuv420p`,
        '-an',
        '-c:v', 'libx264', '-preset', 'medium', '-crf', '20', '-pix_fmt', 'yuv420p', '-g', String(FPS * 2),
        '-map_metadata', '-1', '-fflags', '+bitexact', '-flags:v', '+bitexact',
        '-movflags', '+faststart',
        join(outDir, mp4),
      ],
      'ffmpeg encode',
    );
    const files = publishFiles({ outDir, name, bytes, records });

    const result = {
      ...files,
      totalMs,
      leadInSeconds: leadIn,
      leadInEstimateMs: Math.round(leadInEstimateMs),
      leadInDeltaMs: lead.deltaMs,
      // Mean grey of the title bar and the terminal in the frame at the cut.
      leadInFrame: { titleBar: lead.frame.titleBar, terminal: lead.frame.terminal },
      maxDriftMs: Math.round(drift),
      captions: records.filter((r) => r.type === 'caption').length,
    };
    log(
      `render: ${records.length} records, timeline ${totalMs} ms, ${result.captions} captions; ` +
        `lead-in black ${black.start.toFixed(3)}-${black.end.toFixed(3)} s; ` +
        `max step drift ${result.maxDriftMs} ms`,
    );
    log(`render: ${wroteLine(result)}`);
    return result;
  } catch (e) {
    // DEMO_KEEP_RAW=<dir> keeps the raw recording of a failed render there;
    // the render's error is thrown whether or not that copy works.
    if (env.DEMO_KEEP_RAW) warn(`render: ${keepRawRecording(rawDir, env.DEMO_KEEP_RAW)}`);
    throw e;
  } finally {
    rmSync(rawDir, { recursive: true, force: true });
  }
}

const USAGE = 'usage: node scripts/demo/render.mjs <transcript.jsonl> --out <dir> [--secret-env NAME]... [--secret-file PATH]...';

export async function main(argv) {
  let transcript;
  let out;
  const secretEnv = [];
  const secretFiles = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--out' && i + 1 < argv.length) out = argv[++i];
    else if (a === '--secret-env' && i + 1 < argv.length) secretEnv.push(argv[++i]);
    else if (a === '--secret-file' && i + 1 < argv.length) secretFiles.push(resolve(argv[++i]));
    else if (a === '-h' || a === '--help') {
      console.log(USAGE);
      return 0;
    } else if (!a.startsWith('--') && transcript === undefined) transcript = a;
    else {
      console.error(`render: unexpected argument ${printableName(JSON.stringify(a))}\n${USAGE}`);
      return 2;
    }
  }
  if (!transcript || !out) {
    console.error(`render: a transcript and --out are required\n${USAGE}`);
    return 2;
  }
  try {
    await render(resolve(transcript), resolve(out), { secretEnv, secretFiles });
    return 0;
  } catch (e) {
    console.error(`render: ${String(e.message).split('\n').map(printableName).join('\n')}`);
    return 1;
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  process.exitCode = await main(process.argv.slice(2));
}
