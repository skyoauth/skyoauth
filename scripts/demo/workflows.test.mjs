// Pins the CI wiring of scripts/demo (pure, no dependencies):
//   node --test scripts/demo/workflows.test.mjs
//
// ci.yml: no `pull_request_target`; the `demo-transcripts` job runs for
// every change (no `needs`, no `if`, no `defaults`), installs with `npm ci
// --ignore-scripts`, runs the pure self-tests, the transcript check against
// the committed test keys and the milestone check (`check-milestone`, proposal
// 6.7: the sample milestone, always, and every tests/demo/golden/*/ directory,
// with every test key, failing on a .jsonl under tests/demo/golden/ outside a
// milestone directory; its script exactly the approved one), and `ci-passed`
// both needs it and requires its result to be `success`.
// demo.yml: read-only (`permissions: contents: read` at the top and in
// every job, no other permission), no `pull_request_target`, no secret, no
// `defaults`, no `${{ }}` inside a script (comment lines included: GitHub
// substitutes them too), `npm ci --ignore-scripts`; the
// checkout of the pull request's head (6.4) and the commit the opening
// caption names, from the approved expression only; the check and the
// renders against the committed test keys, each render step in one approved
// shape (`if: ${{ !cancelled() }}`, `shell: bash`, DEMO_KEEP_RAW only, a
// `run: |` block, no `cd`, no here-document) running one approved whole
// command as its last, with nothing chained to it, and its whole script
// exactly the approved one (scriptDifference: comments, blank lines and
// continuation lines aside, as bash reads them); the milestones
// rendered only from tests/demo/golden/*/ (a positive allow-list), never
// the sample milestone (scripts/demo/sample/m1a: invented, but its id is
// M1a, so a render would publish an invented m1a.mp4; proposal 6.7); the
// checksum verification `if: ${{ !cancelled() }}` (never
// continue-on-error) and the video upload only after it passed, with the
// approved globs; a raw-recording upload only on failure (its own
// artifact name, 3 days, no error when empty); every action GitHub's own
// at a major tag (`uses: actions/<name>@v<N>`, no other spelling of the
// key); the job's timeout-minutes from the 6.5 rule over the committed
// golden milestones; and it is not wired into ci.yml.
//
// The workflows are read as text with strict line patterns (the layout
// ci.yml uses: two-space indents, block lists), not with a YAML library,
// so a workflow holding another YAML line break (CR, NEL, LS, PS), an
// anchor, alias, tag, `?` key or escape in a double-quoted scalar is
// refused whole; each rule has a mutant below that it must catch.

import assert from 'node:assert/strict';
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { prepareMilestone } from './render.mjs';
import timing from './timing.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const WORKFLOWS = join(ROOT, '.github', 'workflows');
const GOLDEN = join(ROOT, 'tests', 'demo', 'golden');
const CI = readFileSync(join(WORKFLOWS, 'ci.yml'), 'utf8');
const DEMO = readFileSync(join(WORKFLOWS, 'demo.yml'), 'utf8');

// The characters YAML also reads as a line break (checked with PyYAML: a
// lone CR, NEL, LS and PS each split a `run: |` block and a mapping), and
// the line patterns here do not: a `.` stops at a CR, and a NEL in a
// comment would hide the next line from them. A workflow holding any is
// refused whole, with this one finding.
const NAMES = { '\r': 'a CR (U+000D)', '\u0085': 'a NEL (U+0085)', '\u2028': 'an LS (U+2028)', '\u2029': 'a PS (U+2029)' };
export function lineBreakProblem(file, text) {
  const i = text.search(/[\r\u0085\u2028\u2029]/);
  if (i < 0) return '';
  const line = text.slice(0, i).split('\n').length;
  return `${file} has ${NAMES[text[i]]} on line ${line}, which YAML reads as a line break and these checks do not: end lines with \\n alone`;
}

// The YAML outside the subset these line patterns read, refused whole: an
// anchor, alias or tag (`&a`, `*a`, `!t`), a `?` key, and a double-quoted
// scalar holding a backslash (an escape: `"u\x73es"`, `"\x24{{"`) or
// going on to the next line. Only the lines outside block scalars are
// read (a `run: |` script may hold `&&`, `*` and `\"`), with each `${{ }}`
// taken out first (its `{`, `,` and `!` are no YAML).
const OUTSIDE = [
  ['an anchor, alias or tag (&, *, !)', /(?:^\s*(?:-\s+)*|:\s+|[[{,]\s*)[&*!]/],
  ['a ? key', /^\s*(?:-\s+)*\?(?:\s|$)/],
  ['a double-quoted scalar with a backslash or over several lines', /(?:^\s*(?:-\s+)*|:\s+|[[{,]\s*)"[^"\\]*(?:\\|$)/],
];
export function yamlSubsetProblems(file, text) {
  const out = [];
  let block = -1;
  text.split('\n').forEach((l, i) => {
    if (block >= 0 && (l.trim() === '' || l.length - l.trimStart().length > block)) return;
    block = -1;
    if (/^\s*(?:#|$)/.test(l)) return;
    const bare = l.replace(/\$\{\{.*?\}\}/g, 'X');
    for (const [what, re] of OUTSIDE) if (re.test(bare)) out.push(`${file} has ${what} on line ${i + 1}, outside the YAML these checks read: ${JSON.stringify(l.trim())}`);
    const header = /^(\s*(?:-\s+)*)[^\s#][^:]*:\s+[|>][-+0-9]*\s*(?:#.*)?$/.exec(l);
    if (header) block = header[1].length;
  });
  return out;
}

// Job id -> body (the lines indented four or more spaces after `  id:`, and
// blank or comment lines at any indent: YAML does not end a job there).
export function jobs(text) {
  const at = text.search(/^jobs:\n/m);
  if (at < 0) return new Map();
  const out = new Map();
  for (const m of text.slice(at).matchAll(/^ {2}([A-Za-z0-9_-]+):\n((?:(?: {4}.*|[ \t]*(?:#.*)?)\n)*)/gm)) out.set(m[1], m[2]);
  return out;
}

// A job's block-list `needs`.
const needsOf = (body) => {
  const block = /^ {4}needs:\n((?: {6}- .*\n)+)/m.exec(body ?? '');
  return block ? block[1].split('\n').filter(Boolean).map((l) => l.replace(/^ {6}- /, '').trim()) : [];
};

// Lines that are not comments.
const code = (text) => text.split('\n').filter((l) => !/^\s*#/.test(l));

// Lines with shell continuations joined: a line that ends in a backslash
// (trailing blanks allowed) is joined, with a space, to the next one, so
// each element is one whole command.
export function commands(lines) {
  const out = [];
  let pending = null;
  for (const l of lines) {
    const joined = pending === null ? l : `${pending} ${l.trimStart()}`;
    if (/\\\s*$/.test(joined)) pending = joined.replace(/\\\s*$/, '').trimEnd();
    else {
      out.push(joined);
      pending = null;
    }
  }
  if (pending !== null) out.push(pending);
  return out;
}

// One whole command (commands()) split into its simple commands: a comment
// (a `#` at the start of a word, to the end of the line) is dropped, and
// the rest is split on `;`, `&&`, `||`, `|`, `|&` and `&` (not the `&` of a
// redirection such as `2>&1`). Quotes are not parsed: a separator or a `#`
// inside quotes also splits or cuts, which can only drop words from the
// script's command, never add some.
export function simpleCommands(command) {
  return command
    .replace(/(^|\s)#.*$/, '')
    .split(/\s*(?:;|&&|\|\||\|&|\||(?<![<>])&(?!>))\s*/)
    .filter((c) => c.trim() !== '');
}

// The steps of a job body or a workflow (each from its `      - ` line), and
// the one named `name` ('' when there is none).
const stepsOf = (text) => text.split(/^(?= {6}- )/m).filter((s) => /^ {6}- /.test(s));
const stepNamed = (steps, name) => steps.find((st) => st.startsWith(`      - name: ${name}\n`)) ?? '';

// A step's script: the inline value of its `run:` or the lines of its block
// (folded or literal, any chomping; a blank line, whatever blanks it holds,
// does not end a block), '' when it has none.
export function runScript(step) {
  const m = /^ {8}run:(.*)\n((?:(?: {9,}.*|[ \t]*)\n)*)/m.exec(step.endsWith('\n') ? step : `${step}\n`);
  if (!m) return '';
  return /^ *[|>][-+]?\s*$/.test(m[1]) ? m[2] : m[1];
}

// The words of a simple command (blanks collapsed): what the exact-command
// pins compare.
const words = (command) => command.trim().split(/\s+/).join(' ');

// The whole commands of `script` (commands(): continuation lines joined, a
// trailing comment dropped, also one glued to an operator as in `&&#x`,
// blank ones skipped) that match `re`: there is at
// least one, and each is exactly `approved`, word for word. So no argument
// can be added, dropped, moved or replaced, and nothing can be chained to it
// (`|| true`, a trailing `&`, `; true`) to hide its failure or detach it.
// It is also the script's last command, so nothing after it can close a
// block that skips it (`if false; then ... fi`, a function never called),
// and the command before it does not end in `||`, `&&` or `|` (bash would
// join the two: `true ||` on the line before skips it).
function onlyCommand(script, re, approved) {
  const all = commands(script.split('\n'))
    .map((c) => c.replace(/(^|[\s;&|(<>])#.*$/, '$1'))
    .filter((c) => c.trim() !== '');
  const found = all.filter((c) => re.test(c));
  return (
    found.length > 0 &&
    found.every((c) => words(c) === approved) &&
    words(all.at(-1)) === approved &&
    !(all.length > 1 && /(?:\|\||&&|\|&?)\s*$/.test(all.at(-2)))
  );
}

// A here-document or here-string (`<<`) in `script`: an unterminated one
// would take every later line, the approved command included, as its text.
const hereDocument = (script) => /<</.test(script);

// A script as bash reads it, for the exact pins: its commands, each as
// { line, text } (line: the run block line it starts on, from 1). A small
// lexer, not a regex, so quoting is honoured: a comment (an unquoted `#` at
// the start of a word, after a blank, `;`, `&`, `|`, `(`, `<` or `>` but
// not `)`, to the end of its line) is dropped, which ends the
// line, so a backslash in a comment continues nothing; a backslash-newline
// outside single quotes is removed (`a\` then `b` is `ab`); a newline inside
// quotes stays in the text; a blank run outside quotes is one space, and
// quoted text is kept as written. Blank commands are skipped. Equal texts
// are then the same words to bash, whatever comments, blank lines,
// indentation or continuation lines surround them.
export function scriptLines(script) {
  const out = [];
  let text = '';
  let start = 0;
  let quote = '';
  let gap = false;
  let wordStart = true;
  const add = (s, boundary = false) => {
    if (gap && text !== '') text += ' ';
    gap = false;
    text += s;
    wordStart = boundary;
  };
  const lines = script.split('\n');
  lines.forEach((l, i) => {
    if (text === '' && quote === '') start = i;
    let continued = false;
    for (let j = 0; j < l.length; j++) {
      const c = l[j];
      if (quote === "'") {
        text += c;
        if (c === "'") quote = '';
      } else if (c === '\\') {
        if (j === l.length - 1) continued = true;
        else if (quote === '"') text += c + l[++j];
        else add(c + l[++j]);
      } else if (quote === '"') {
        text += c;
        if (c === '"') quote = '';
      } else if (c === ' ' || c === '\t') {
        gap = true;
        wordStart = true;
      } else if (c === '#' && wordStart) {
        break;
      } else {
        // Not `)`: `$(a)#b`, `(a)#b` and `<(a)#b` are one word to bash.
        add(c, /[;&|(<>]/.test(c));
        if (c === "'" || c === '"') quote = c;
      }
    }
    if (continued) return;
    if (quote !== '') {
      text += '\n';
      return;
    }
    if (text !== '') out.push({ line: start + 1, text });
    text = '';
    gap = false;
    wordStart = true;
  });
  if (text !== '') out.push({ line: start + 1, text });
  return out;
}

// A literal run block as YAML hands it to the shell: the block's
// indentation (its first non-blank line's) removed from each line. It
// matters: `a\` then an indented `#b` is a comment in the block as written
// but `a#b` to bash.
export function unindent(block) {
  const n = /^( *)\S/m.exec(block)?.[1].length ?? 0;
  const indent = ' '.repeat(n);
  return block
    .split('\n')
    .map((l) => (l.startsWith(indent) ? l.slice(n) : l.trim() === '' ? '' : l))
    .join('\n');
}

// The first difference between a step's run block (unindented, then read by
// scriptLines) and the approved lines (each read by scriptLines too), as a
// finding naming the constant that holds them; '' when there is none.
export function scriptDifference(block, approved, constant) {
  const found = scriptLines(unindent(block));
  const expected = approved.flatMap((l) => scriptLines(l).map((c) => c.text));
  const end = 'the end of the script';
  for (let i = 0; i < Math.max(found.length, expected.length); i++) {
    if (found[i]?.text === expected[i]) continue;
    const where = found[i] ? `line ${found[i].line} of its run block` : 'the end of its run block';
    const e = expected[i] === undefined ? end : JSON.stringify(expected[i]);
    const f = found[i] ? JSON.stringify(found[i].text) : end;
    return `is not exactly the approved script (comments, blank lines and continuation lines aside): at ${where}, expected ${e}, found ${f} (the approved script is ${constant} in scripts/demo/workflows.test.mjs)`;
  }
  return '';
}

// A positive allow-list on a shell variable: once every allowed form is
// removed from `script`, the name is no longer there as a word (so it is
// neither assigned, appended to, read into nor expanded any other way).
export function onlyUses(script, name, allowed) {
  let rest = script;
  for (const form of allowed) rest = rest.split(form).join('');
  return !new RegExp(`(?<![A-Za-z0-9_])${name}(?![A-Za-z0-9_])`).test(rest);
}

// A simple command of `script` that changes the directory (cd, pushd, popd,
// also after `(`, `{`, `!`, `builtin` or `command`).
const changesDirectory = (script) =>
  commands(script.split('\n'))
    .flatMap(simpleCommands)
    .some((c) => /^[\s({!]*(?:(?:builtin|command|then|else|do)\s+)*(?:cd|pushd|popd)(?:\s|$)/.test(c));

// Exactly one line of `script` is `line` (after its indent).
const oneLine = (script, line) => script.split('\n').filter((l) => l.trim() === line).length === 1;

// The approved commands and the approved forms of their variables.
export const CHECK_MILESTONE = 'node scripts/demo/transcript.mjs check-milestone "${secret_files[@]}" scripts/demo/sample/m1a "${milestones[@]}"';
export const RENDER_SAMPLE = 'node scripts/demo/render.mjs scripts/demo/sample/sample.transcript.jsonl --out "$RUNNER_TEMP/demo" --commit "$commit" "${secret_files[@]}"';
export const RENDER_MILESTONES = 'node scripts/demo/render.mjs --milestone "${milestones[@]}" --out "$RUNNER_TEMP/demo" --commit "$commit" "${secret_files[@]}"';
const GOLDEN_GLOB = 'milestones=(tests/demo/golden/*/)';
const MILESTONE_USES = [GOLDEN_GLOB, '"${milestones[@]}"', '${#milestones[@]}'];
const KEYS_FIND = "mapfile -d '' keys < <(find tests/conformance/fixtures -type f -name '*.test-key.json' -print0 | LC_ALL=C sort -z)";
const KEYS_LOOP = 'for key in "${keys[@]}"; do secret_files+=(--secret-file "$key"); done';
const STRAYS_FIND = "mapfile -d '' strays < <(find tests/demo/golden -name '*.jsonl' ! -path 'tests/demo/golden/*/*' -print0)";
const SECRET_FILES_READ = `mapfile -d '' secret_files < "$RUNNER_TEMP/demo-secret-files"`;
const COMMIT_READ = 'commit=$(<"$RUNNER_TEMP/demo-commit")';
const GOLDEN_TEST = 'test -d tests/demo/golden';
const GLOB_OPTIONS = 'shopt -s nullglob dotglob';
// The approved scripts, each the one place its step's text is written: the
// step's script must be exactly these lines (scriptDifference), and its last
// line is the approved command the other pins name too (CHECK_MILESTONE,
// RENDER_SAMPLE, RENDER_MILESTONES). A line other pins name is one of the
// constants above, so a change to it is still one edit.
export const CHECK_MILESTONE_SCRIPT = [
  GOLDEN_TEST,
  GLOB_OPTIONS,
  GOLDEN_GLOB,
  STRAYS_FIND,
  KEYS_FIND,
  'echo "Golden milestone directories: ${#milestones[@]}; test-key files: ${#keys[@]}"',
  'if [ "${#strays[@]}" -ne 0 ]; then',
  `  echo "\${#strays[@]} .jsonl file(s) under tests/demo/golden/ outside a milestone directory; list them with: find tests/demo/golden -name '*.jsonl' ! -path 'tests/demo/golden/*/*'"`,
  '  exit 1',
  'fi',
  'if [ "${#keys[@]}" -eq 0 ]; then',
  '  echo "No *.test-key.json under tests/conformance/fixtures: no test key values to check against"',
  '  exit 1',
  'fi',
  'secret_files=()',
  KEYS_LOOP,
  CHECK_MILESTONE,
];
export const RENDER_SAMPLE_SCRIPT = [SECRET_FILES_READ, COMMIT_READ, RENDER_SAMPLE];
export const RENDER_MILESTONES_SCRIPT = [
  SECRET_FILES_READ,
  COMMIT_READ,
  GLOB_OPTIONS,
  GOLDEN_GLOB,
  'echo "Golden milestone directories: ${#milestones[@]}"',
  'if [ "${#milestones[@]}" -eq 0 ]; then',
  '  echo "No golden milestone directory yet: nothing to render"',
  '  exit 0',
  'fi',
  RENDER_MILESTONES,
];
// The commit the opening caption names (proposal 6.4): the pull request's
// head on a pull_request run, github.sha otherwise. The checkout and the
// caption take it from this one expression, through `with:` and `env:`,
// never spliced into a script.
export const COMMIT_EXPRESSION = "${{ github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.sha }}";
// Every action of demo.yml is GitHub's own (`actions/<name>`), pinned by
// major tag (`@v7`), as in ci.yml: any `@v<N>` is accepted, so a Dependabot
// bump passes, and nothing else (`@main`, a SHA, `@v7.1`, no ref, another
// owner, a local or docker action). majorTag writes the tag as `@v<N>` for
// the exact step comparisons.
export const ACTION = /^actions\/[a-z-]+@v[0-9]+$/;
const majorTag = (text) => text.replace(/^( *(?:- )?uses: actions\/[a-z-]+)@v[0-9]+$/gm, '$1@v<N>');
const CHECKOUT_STEP = ['      - uses: actions/checkout@v<N>', '        with:', `          ref: ${COMMIT_EXPRESSION}`, '          persist-credentials: false', ''].join('\n');
const COMMIT_STEP = [
  '      - name: Name the rendered commit',
  '        shell: bash',
  '        env:',
  `          COMMIT_SHA: ${COMMIT_EXPRESSION}`,
  '          LC_ALL: C',
  '        run: |',
  '          if [ "$(git rev-parse HEAD)" != "$COMMIT_SHA" ]; then',
  '            echo "The checkout is not the commit the opening caption names"',
  '            exit 1',
  '          fi',
  '          commit="${COMMIT_SHA:0:12}"',
  '          if ! [[ "$commit" =~ ^[0-9a-f]{7,12}$ ]]; then',
  '            echo "The commit is not 7 to 12 lower-case hex digits"',
  '            exit 1',
  '          fi',
  `          printf '%s' "$commit" > "$RUNNER_TEMP/demo-commit"`,
  '          echo "The opening caption names commit $commit"',
  '',
].join('\n');
const VERIFY_STEP = [
  '      - name: Verify the checksums',
  '        id: verify',
  '        if: ${{ !cancelled() }}',
  '        working-directory: ${{ runner.temp }}/demo',
  '        run: sha256sum --strict -c SHA256SUMS',
  '',
].join('\n');
const UPLOAD_PATHS = ['*.mp4', '*.vtt', '*.transcript.jsonl', '*.milestone.json', 'SHA256SUMS'].map((g) => `            \${{ runner.temp }}/demo/${g}`).join('\n');

// The "Check the milestones" step of demo-transcripts (proposal 6.7).
function checkMilestoneProblems(job) {
  const out = [];
  const steps = stepsOf(code(job).join('\n'));
  const named = steps.filter((st) => st.startsWith('      - name: Check the milestones\n'));
  if (named.length !== 1) return [`demo-transcripts has ${named.length} "Check the milestones" steps, not 1`];
  const step = named[0];
  const script = runScript(step);
  const at = (what) => `the "Check the milestones" step of demo-transcripts ${what}`;
  if (!/^ {6}- name: Check the milestones\n {8}if: success\(\) \|\| failure\(\)\n {8}shell: bash\n {8}run: \|\n(?:(?: {10}.*)?\n)*$/.test(`${step.trimEnd()}\n`)) {
    out.push(at('is not exactly if: success() || failure(), shell: bash and a run: | block'));
  }
  const lines = script.split('\n').map((l) => l.trim());
  // The whole script, read from the job as written (a YAML comment line
  // inside a run block is script text, so it is not filtered out here).
  const written = stepsOf(job).filter((st) => st.startsWith('      - name: Check the milestones\n'));
  const exact = written.length === 1 ? scriptDifference(runScript(written[0]), CHECK_MILESTONE_SCRIPT, 'CHECK_MILESTONE_SCRIPT') : 'is not one step';
  if (exact) out.push(at(exact));
  if (!oneLine(script, GOLDEN_TEST)) out.push(at('does not require tests/demo/golden'));
  const shopt = lines.indexOf(GLOB_OPTIONS);
  if (shopt < 0 || shopt > lines.indexOf(GOLDEN_GLOB)) out.push(at('does not set nullglob and dotglob before its glob (no golden directory must pass nothing, not the pattern)'));
  if (!oneLine(script, GOLDEN_GLOB) || !onlyUses(script, 'milestones', MILESTONE_USES)) out.push(at('does not take its golden milestones from tests/demo/golden/*/ alone'));
  if (!onlyCommand(script, /check-milestone/, CHECK_MILESTONE)) out.push(at(`does not run exactly, as its last command: ${CHECK_MILESTONE}`));
  if (hereDocument(script)) out.push(at('has a here-document (<<), which could swallow the command'));
  if (
    !oneLine(script, KEYS_FIND) ||
    !onlyUses(script, 'keys', [KEYS_FIND, '"${keys[@]}"', '${#keys[@]}']) ||
    !/^ {10}if \[ "\$\{#keys\[@\]\}" -eq 0 \]; then\n(?: {12}.*\n)* {12}exit 1\n {10}fi$/m.test(script) ||
    !oneLine(script, 'secret_files=()') ||
    !oneLine(script, KEYS_LOOP) ||
    !onlyUses(script, 'secret_files', ['secret_files=()', KEYS_LOOP, '"${secret_files[@]}"'])
  ) {
    out.push(at('does not pass every *.test-key.json as --secret-file, failing when there is none'));
  }
  if (
    !oneLine(script, STRAYS_FIND) ||
    !onlyUses(script, 'strays', [STRAYS_FIND, '${#strays[@]}']) ||
    !/^ {10}if \[ "\$\{#strays\[@\]\}" -ne 0 \]; then\n(?: {12}.*\n)* {12}exit 1\n {10}fi$/m.test(script)
  ) {
    out.push(at('does not fail on a .jsonl under tests/demo/golden/ outside a milestone directory'));
  }
  if (changesDirectory(script)) out.push(at('changes directory'));
  return out;
}

export function ciProblems(ci) {
  const breaks = lineBreakProblem('ci.yml', ci);
  if (breaks) return [breaks];
  const subset = yamlSubsetProblems('ci.yml', ci);
  if (subset.length > 0) return subset;
  const out = [];
  if (/pull_request_target/.test(code(ci).join('\n'))) out.push('ci.yml uses pull_request_target');
  const all = jobs(ci);
  const job = all.get('demo-transcripts');
  if (!job) return ['ci.yml has no demo-transcripts job'];
  if (/^ {4}(needs|if):/m.test(job)) out.push('demo-transcripts has a needs or if: it must run for every change');
  if (/^ {4}defaults:/m.test(job)) out.push('demo-transcripts has job defaults (a shell or working-directory under every step)');
  if (!/^ {4}permissions:\n {6}contents: read\n(?! {6})/m.test(job)) out.push('demo-transcripts is not permissions: contents: read');
  const npm = npmCi(job);
  out.push(...npm.problems);
  if (npm.demoInstalls !== 1) out.push(`demo-transcripts has ${npm.demoInstalls} scripts/demo npm ci steps, not 1`);
  if (!/^ {10}cache-dependency-path: scripts\/demo\/package-lock\.json$/m.test(job)) out.push('demo-transcripts does not key its npm cache on scripts/demo/package-lock.json');
  if (!/find scripts\/demo -maxdepth 1 -type f -name '\*\.test\.mjs' ! -name '\*\.e2e\.test\.mjs'/.test(job) || !/node --test "\$\{tests\[@\]\}"/.test(job)) {
    out.push('demo-transcripts does not run the pure self-tests of scripts/demo');
  }
  if (!/node scripts\/demo\/transcript\.mjs check "\$\{secret_files\[@\]\}" scripts\/demo\/sample\/sample\.transcript\.jsonl "\$\{goldens\[@\]\}"/.test(job)) {
    out.push('demo-transcripts does not check the sample and the goldens against the test keys');
  }
  if (!/find tests\/conformance\/fixtures -type f -name '\*\.test-key\.json'/.test(job) || !/secret_files\+=\(--secret-file "\$key"\)/.test(job)) {
    out.push('demo-transcripts does not pass every *.test-key.json as --secret-file');
  }
  out.push(...checkMilestoneProblems(job));
  // Read as written: GitHub substitutes ${{ }} in the whole run string,
  // comment lines included, before bash starts.
  for (const step of stepsOf(job)) {
    if (/\$\{\{/.test(runScript(step))) out.push(`demo-transcripts expands a \${{ }} expression inside a script: ${JSON.stringify(step.split('\n')[0].trim())}`);
  }
  const gate = all.get('ci-passed') ?? '';
  if (!needsOf(gate).includes('demo-transcripts')) out.push('ci-passed does not need demo-transcripts');
  if (!/^ {10}DEMO_TRANSCRIPTS: \$\{\{ needs\.demo-transcripts\.result \}\}$/m.test(gate)) out.push('ci-passed does not read the demo-transcripts result');
  if (!/^ {10}if \[ "\$DEMO_TRANSCRIPTS" != success \]; then\n {12}echo .*\n {12}exit 1\n {10}fi$/m.test(gate)) {
    out.push('ci-passed does not require demo-transcripts to succeed (a skip would pass)');
  }
  for (const [id, body] of all) {
    if (id !== 'demo-transcripts' && /scripts\/demo\/render|render\.e2e/.test(code(body).join('\n'))) out.push(`ci.yml job ${id} renders the demo: that belongs to demo.yml`);
  }
  return out;
}

// Every problem of the npm ci lines in `text`: each must carry
// --ignore-scripts when it runs in scripts/demo; returns the count of
// scripts/demo installs too.
function npmCi(body) {
  const problems = [];
  let demoInstalls = 0;
  for (const step of body.split(/^(?= {6}- )/m)) {
    if (!/\bnpm ci\b/.test(code(step).join('\n'))) continue;
    if (!/^ {8}working-directory: scripts\/demo$/m.test(step)) continue;
    demoInstalls++;
    if (!/^ {8}run: npm ci --ignore-scripts$/m.test(step)) problems.push('a scripts/demo npm ci without --ignore-scripts');
  }
  return { problems, demoInstalls };
}

// The job's timeout-minutes by the rule of proposal 6.5: 15 (setup, the e2e
// test and the sample render) plus, for each golden milestone directory
// under `goldenRoot`, twice its video length in minutes plus 2, rounded up.
// The length is that of the stream as played with --commit (the opening
// caption included), from timing.js, as render.mjs computes it.
export function expectedTimeoutMinutes(goldenRoot = GOLDEN) {
  let minutes = 15;
  const dirs = readdirSync(goldenRoot, { withFileTypes: true })
    .filter((e) => e.isDirectory())
    .map((e) => e.name)
    .sort();
  for (const name of dirs) {
    const { played } = prepareMilestone(join(goldenRoot, name), { secrets: new Map(), commit: 'abcdefabcdef' });
    const totalMs = timing.totalMs(timing.buildTimeline(played));
    minutes += Math.ceil((2 * totalMs) / 60000 + 2);
  }
  return minutes;
}

export function demoProblems(demo, { goldenRoot = GOLDEN } = {}) {
  const breaks = lineBreakProblem('demo.yml', demo);
  if (breaks) return [breaks];
  const subset = yamlSubsetProblems('demo.yml', demo);
  if (subset.length > 0) return subset;
  const out = [];
  const lines = code(demo);
  const text = lines.join('\n');
  if (/pull_request_target/.test(text)) out.push('demo.yml uses pull_request_target');
  if (/\$\{\{\s*secrets\./.test(text)) out.push('demo.yml reads a secret');
  if (/^\s*defaults:/m.test(text)) out.push('demo.yml has defaults (a shell or working-directory under every step)');
  if (!/^permissions:\n {2}contents: read\n(?! )/m.test(`${text}\n`)) out.push('demo.yml top-level permissions are not exactly contents: read');
  // Every permissions block, at any level, holds contents: read and nothing else.
  for (const m of `${text}\n`.matchAll(/^( *)permissions:(.*)\n((?:\1 {2}.*\n)*)/gm)) {
    const body = m[3].split('\n').filter(Boolean).map((l) => l.trim());
    if (m[2].trim() !== '' || body.length !== 1 || body[0] !== 'contents: read') out.push(`demo.yml has a permissions block other than contents: read: ${JSON.stringify(m[0])}`);
  }
  if (!/^on:\n {2}push:\n {4}branches: \[main\]\n {2}pull_request:\n {4}paths:\n {6}- scripts\/demo\/\*\*\n {6}- tests\/demo\/\*\*\n {6}- \.github\/workflows\/demo\.yml\n {2}workflow_dispatch:\n(?!(?:[ \t]*\n)*[ \t])/m.test(`${text}\n`)) {
    out.push('demo.yml triggers are not push to main, pull_request on its paths and workflow_dispatch');
  }
  // Any line with `uses` as a key, however spelled (`-   uses:`, `uses :`,
  // `"uses":`, `- { uses: ... }`), must be `uses: <action>` in block style.
  for (const l of lines.filter((l) => /(^|[\s{,])["']?uses["']?\s*:/.test(l))) {
    const m = /^ *(?:- )?uses: (\S*)$/.exec(l);
    if (!m) out.push(`demo.yml has a uses key not written as "uses: <action>": ${JSON.stringify(l.trim())}`);
    else if (!ACTION.test(m[1])) out.push(`demo.yml uses an action that is not actions/<name>@v<N>: ${JSON.stringify(m[1])}`);
  }
  const all = jobs(text);
  if (all.size === 0) out.push('demo.yml has no jobs');
  for (const [id, body] of all) {
    const npm = npmCi(body);
    out.push(...npm.problems);
    if (npm.demoInstalls === 0 && /\bnpm ci\b/.test(body)) out.push(`demo.yml job ${id} runs npm ci outside scripts/demo`);
  }
  if (!/^ {10}if-no-files-found: error$/m.test(text)) out.push('demo.yml upload does not error on no files');
  // A render command (render.mjs) naming anything under scripts/demo/sample/
  // but the single sample transcript. The whole command is read: a line
  // ending in a backslash is joined with the next (shell continuation), so
  // a path on a continuation line is part of the command.
  if (commands(lines).some((l) => /render\.mjs/.test(l) && /scripts\/demo\/sample\/(?!sample\.transcript\.jsonl\b)/.test(l))) {
    out.push('demo.yml renders the sample milestone: it is rendered only by the e2e test');
  }
  // Nor is anything of scripts/demo/sample but the sample transcript named
  // anywhere else (copied into tests/demo/golden, say).
  if (/scripts\/demo\/sample(?!\/sample\.transcript\.jsonl\b)/.test(text)) out.push('demo.yml names scripts/demo/sample other than the sample transcript: the sample milestone is rendered only by the e2e test');
  if (!/^ {10}retention-days: \$\{\{ github\.event_name == 'pull_request' && 7 \|\| 90 \}\}$/m.test(text)) out.push('demo.yml retention is not 7 days on pull requests, 90 otherwise');
  // The test keys: listed once (failing when there are none), then passed
  // to both the check and the render.
  if (
    !/find tests\/conformance\/fixtures -type f -name '\*\.test-key\.json'/.test(text) ||
    !/if \[ "\$\{#keys\[@\]\}" -eq 0 \]; then\n(?: {12}.*\n)* {12}exit 1\n/.test(text) ||
    !/printf -- '--secret-file\\0%s\\0' "\$key"; done > "\$RUNNER_TEMP\/demo-secret-files"/.test(text)
  ) {
    out.push('demo.yml does not list every *.test-key.json as --secret-file, failing when there is none');
  }
  const steps = stepsOf(text);
  const step = (name) => stepNamed(steps, name);
  // No ${{ }} expression is spliced into a script (expression injection):
  // values reach a script through env: or a file. The steps are read as
  // written: GitHub substitutes ${{ }} in the whole run string, comment
  // lines included, before bash starts (`# ${{ ... }}` can yield a line).
  for (const st of stepsOf(demo)) {
    if (/\$\{\{/.test(runScript(st))) out.push(`demo.yml expands a \${{ }} expression inside a script: ${JSON.stringify(st.split('\n')[0].trim())}`);
  }
  const keys = / {10}mapfile -d '' secret_files < "\$RUNNER_TEMP\/demo-secret-files"\n/;
  // The keys are an argument of the command itself: each step is read as
  // whole commands (commands(), continuation lines joined), each split into
  // simple commands (simpleCommands(): a trailing comment dropped, split on
  // ;, &&, ||, | and &), and the simple command that runs the script must
  // hold "${secret_files[@]}" as one of its words.
  const withKeys = (name, script) =>
    keys.test(step(name)) &&
    commands(step(name).split('\n'))
      .flatMap(simpleCommands)
      .some((c) => script.test(c) && / "\$\{secret_files\[@\]\}"(?: |$)/.test(c));
  if (!withKeys('Check the transcripts', /^ {10}node scripts\/demo\/transcript\.mjs check /)) {
    out.push('demo.yml checks the transcripts without the test keys');
  }
  // The checkout is the pull request's head on a pull_request run, not the
  // merge commit (proposal 6.4), without persisted credentials: one
  // checkout, exactly the approved step.
  const checkouts = steps.filter((st) => /actions\/checkout/.test(st));
  if (checkouts.length !== 1 || majorTag(checkouts[0].trimEnd()) !== CHECKOUT_STEP.trimEnd()) {
    out.push(`demo.yml does not check out exactly the commit it names, once (actions/checkout@v<N> with ref: ${COMMIT_EXPRESSION} and persist-credentials: false)`);
  }
  // The commit the opening caption names: exactly the approved step
  // (COMMIT_EXPRESSION through env, the checkout compared with it, the
  // first 12 digits validated, written to $RUNNER_TEMP/demo-commit).
  const commitSteps = steps.filter((st) => /Name the rendered commit|demo-commit"$|COMMIT_SHA/m.test(st) && !/^ {6}- name: Render the /.test(st));
  if (commitSteps.length !== 1 || commitSteps[0].trimEnd() !== COMMIT_STEP.trimEnd()) {
    out.push('demo.yml does not name the rendered commit exactly as approved (the "Name the rendered commit" step)');
  }
  // The render steps: render.mjs runs only in these two, each in one shape
  // (no working-directory, no folded block, no other env or shell), with
  // its one approved command, the keys and the commit read as approved, no
  // cd, and DEMO_KEEP_RAW.
  const renderSteps = { 'Render the sample': RENDER_SAMPLE_SCRIPT, 'Render the milestones': RENDER_MILESTONES_SCRIPT };
  const constants = { 'Render the sample': 'RENDER_SAMPLE_SCRIPT', 'Render the milestones': 'RENDER_MILESTONES_SCRIPT' };
  for (const st of steps.filter((s) => /render\.mjs/.test(s))) {
    const name = /^ {6}- name: (.*)\n/.exec(st)?.[1];
    if (!Object.hasOwn(renderSteps, name ?? '')) out.push(`demo.yml runs render.mjs outside the steps "Render the sample" and "Render the milestones": ${JSON.stringify(st.split('\n')[0].trim())}`);
  }
  for (const [name, approvedScript] of Object.entries(renderSteps)) {
    const approved = approvedScript.at(-1);
    const named = steps.filter((st) => st.startsWith(`      - name: ${name}\n`));
    if (named.length !== 1) {
      out.push(`demo.yml has ${named.length} "${name}" steps, not 1`);
      continue;
    }
    const st = named[0];
    const script = runScript(st);
    const at = (what) => `demo.yml step "${name}" ${what}`;
    if (!new RegExp(`^ {6}- name: ${name}\\n {8}if: \\$\\{\\{ !cancelled\\(\\) \\}\\}\\n {8}shell: bash\\n {8}env:\\n {10}DEMO_KEEP_RAW: \\$\\{\\{ runner\\.temp \\}\\}/demo-raw\\n {8}run: \\|\\n(?:(?: {10}.*)?\\n)*$`).test(`${st.trimEnd()}\n`)) {
      out.push(at('is not exactly if: ${{ !cancelled() }}, shell: bash, env DEMO_KEEP_RAW alone and a run: | block'));
    }
    // The whole script exactly, read from the workflow as written.
    const written = stepsOf(demo).filter((s) => s.startsWith(`      - name: ${name}\n`));
    const exact = written.length === 1 ? scriptDifference(runScript(written[0]), approvedScript, constants[name]) : 'is not one step';
    if (exact) out.push(at(exact));
    if (!onlyCommand(script, /render\.mjs/, approved)) out.push(at(`does not run exactly, as its last command: ${approved}`));
    if (hereDocument(script)) out.push(at('has a here-document (<<), which could swallow the command'));
    if (!withKeys(name, /^ {10}node scripts\/demo\/render\.mjs /) || !oneLine(script, SECRET_FILES_READ) || !onlyUses(script, 'secret_files', [SECRET_FILES_READ, '"${secret_files[@]}"'])) {
      out.push(at('renders without the test keys'));
    }
    if (!oneLine(script, COMMIT_READ) || !onlyUses(script, 'commit', [COMMIT_READ, '--commit "$commit"'])) out.push(at('does not pass the commit of the "Name the rendered commit" step alone'));
    if (changesDirectory(script)) out.push(at('changes directory'));
    if (!/^ {8}env:\n {10}DEMO_KEEP_RAW: \$\{\{ runner\.temp \}\}\/demo-raw$/m.test(st)) out.push(`demo.yml step "${name}" does not set DEMO_KEEP_RAW`);
  }
  // The milestones: only the directories of tests/demo/golden/*/ (a
  // positive allow-list: the one glob, under nullglob and dotglob, and the
  // variable used in no other way).
  {
    const script = runScript(step('Render the milestones'));
    const order = script.split('\n').map((l) => l.trim());
    const shopt = order.indexOf(GLOB_OPTIONS);
    if (!oneLine(script, GOLDEN_GLOB) || !onlyUses(script, 'milestones', MILESTONE_USES) || shopt < 0 || shopt > order.indexOf(GOLDEN_GLOB)) {
      out.push('demo.yml step "Render the milestones" does not take its milestones from tests/demo/golden/*/ alone (nullglob and dotglob set first)');
    }
  }
  if (!/^ {8}env:\n {10}DEMO_KEEP_RAW: \$\{\{ runner\.temp \}\}\/demo-raw$/m.test(step('End-to-end test of the renderer'))) out.push('demo.yml step "End-to-end test of the renderer" does not set DEMO_KEEP_RAW');
  // Verify whatever rendered, whether or not the e2e test or a render
  // failed (6.7), and upload only after that check passed: the Verify step
  // exactly (its id, !cancelled(), in the output directory, never
  // continue-on-error, which would leave the job green after a failed
  // check), and the upload gated on its outcome (which continue-on-error
  // would not change: outcome is the result before it applies).
  const verify = step('Verify the checksums');
  if (/^ {8}continue-on-error:/m.test(verify)) out.push('demo.yml step "Verify the checksums" continues on error: a failed check would not fail the job');
  if (verify.trimEnd() !== VERIFY_STEP.trimEnd()) out.push('demo.yml does not verify SHA256SUMS exactly as approved (id: verify, if: ${{ !cancelled() }}, in the output directory)');
  if (!/^ {8}if: \$\{\{ !cancelled\(\) && steps\.verify\.outcome == 'success' \}\}$/m.test(step('Upload the videos'))) {
    out.push("demo.yml step \"Upload the videos\" does not run only after a passing checksum check (if: ${{ !cancelled() && steps.verify.outcome == 'success' }})");
  }
  // The upload: the files directly in the output directory (never the
  // .staging-XXXXXX directory of a killed render), the milestone manifest
  // copies included; the chapters VTT is under *.vtt.
  const paths = /^ {10}path: \|\n((?: {12}.*\n)*)/m.exec(`${step('Upload the videos')}\n`)?.[1] ?? '';
  if (paths.trimEnd() !== UPLOAD_PATHS) out.push('demo.yml does not upload exactly *.mp4, *.vtt, *.transcript.jsonl, *.milestone.json and SHA256SUMS of the output directory');
  const raw = step('Upload the raw recordings of failed renders');
  if (!/^ {8}uses: actions\/upload-artifact@v[0-9]+$/m.test(raw)) out.push('demo.yml does not upload the raw recordings with actions/upload-artifact@v<N>');
  const rawExpected = [
    /^ {8}if: failure\(\)$/m,
    /^ {10}name: demo-raw-recordings-\$\{\{ github\.run_attempt \}\}$/m,
    /^ {10}path: \$\{\{ runner\.temp \}\}\/demo-raw$/m,
    /^ {10}retention-days: 3$/m,
    /^ {10}if-no-files-found: ignore$/m,
  ];
  if (rawExpected.some((re) => !re.test(raw))) out.push('demo.yml does not upload the raw recordings only on failure, as demo-raw-recordings-N for 3 days');
  // The job's timeout (6.5): a milestone PR that adds a golden directory
  // raises it.
  const timeout = /^ {4}timeout-minutes: ([0-9]+)$/m.exec(all.get('render') ?? '');
  let expected;
  try {
    expected = expectedTimeoutMinutes(goldenRoot);
  } catch (e) {
    out.push(`demo.yml timeout-minutes: a golden milestone could not be timed: ${e.message.split('\n')[0]}`);
  }
  if (expected !== undefined && (!timeout || Number(timeout[1]) !== expected)) {
    out.push(`demo.yml render job timeout-minutes is ${timeout ? timeout[1] : 'missing'}, not ${expected} (15, plus per golden milestone twice its video length in minutes plus 2, rounded up)`);
  }
  return out;
}

const TMP = mkdtempSync(join(tmpdir(), 'skyoauth-demo-workflows-'));
after(() => rmSync(TMP, { recursive: true, force: true }));

// A golden root holding a copy of the sample milestone, as a milestone PR
// would add one.
function goldenWithSample() {
  const root = mkdtempSync(join(TMP, 'golden-'));
  cpSync(join(HERE, 'sample', 'm1a'), join(root, 'm1a'), { recursive: true });
  return root;
}

describe('workflow wiring of scripts/demo', () => {
  it('ci.yml: demo-transcripts runs everywhere, checks the milestones, and ci-passed needs it and requires success', () => {
    assert.deepEqual(ciProblems(CI), []);
  });

  it('demo.yml: read-only, no pull_request_target, no secret, npm ci --ignore-scripts, the approved checkout, commit, renders, upload and timeout', () => {
    assert.deepEqual(demoProblems(DEMO), []);
  });

  it('demo.yml is not a job of ci.yml, and ci-passed needs no demo render job', () => {
    assert.ok(!jobs(CI).has('render'));
    assert.ok(!needsOf(jobs(CI).get('ci-passed')).some((j) => /render|demo-video/.test(j)));
  });

  it('the timeout rule: 15 with no golden milestone, and a golden milestone adds twice its length in minutes plus 2, rounded up', () => {
    const empty = mkdtempSync(join(TMP, 'golden-'));
    assert.equal(expectedTimeoutMinutes(empty), 15);
    // The sample milestone plays for well under a minute: 2 * (< 1) + 2,
    // rounded up, is 3 or 4.
    const { played } = prepareMilestone(join(HERE, 'sample', 'm1a'), { secrets: new Map(), commit: 'abcdefabcdef' });
    const totalMs = timing.totalMs(timing.buildTimeline(played));
    assert.ok(totalMs > 3000 && totalMs < 60000, `${totalMs}`);
    assert.equal(expectedTimeoutMinutes(goldenWithSample()), 15 + Math.ceil((2 * totalMs) / 60000 + 2));
  });
});

describe('the wiring checks catch their mutants', () => {
  // The finding of scriptDifference for `where`, exactly: the line of the
  // run block (undefined: its end), the expected and the found text
  // (undefined: the end of the script), and the constant to edit.
  const constantOf = (where) => (/Check the milestones/.test(where) ? 'CHECK_MILESTONE_SCRIPT' : /Render the sample/.test(where) ? 'RENDER_SAMPLE_SCRIPT' : 'RENDER_MILESTONES_SCRIPT');
  const exactAt = (where, line, expected, found) => {
    const quote = (t) => (t === undefined ? 'the end of the script' : JSON.stringify(t));
    const at = line === undefined ? 'the end of its run block' : `line ${line} of its run block`;
    const finding = `${where} is not exactly the approved script (comments, blank lines and continuation lines aside): at ${at}, expected ${quote(expected)}, found ${quote(found)} (the approved script is ${constantOf(where)} in scripts/demo/workflows.test.mjs)`;
    return { test: (p) => p === finding, toString: () => finding };
  };
  // A comment line whose expression GitHub turns into a line `exit 0`.
  const EXPRESSION_COMMENT = `          # \${{ fromJSON('"\\nexit 0"') }}\n`;
  // The "Check the milestones" step of ci.yml, for the mutants below.
  const ciMilestoneStep = (t) => /^ {6}- name: Check the milestones\n(?: {8}.*\n|\n)*/m.exec(t)[0];
  const inCiStep = (from, to) => (t) => t.replace(ciMilestoneStep(t), ciMilestoneStep(t).replace(from, to));
  const ciMutants = [
    ['ci-passed without the need', (t) => t.replace('      - demo-transcripts\n', ''), /ci-passed does not need demo-transcripts/],
    ['ci-passed without the result', (t) => t.replace(/ {10}DEMO_TRANSCRIPTS: .*\n/, ''), /does not read the demo-transcripts result/],
    ['ci-passed without the status check', (t) => t.replace(/ {10}if \[ "\$DEMO_TRANSCRIPTS" != success \]; then\n.*\n.*\n {10}fi\n/, ''), /does not require demo-transcripts to succeed/],
    ['status check that does not exit', (t) => t.replace(/("\$DEMO_TRANSCRIPTS" != success \]; then\n.*\n) {12}exit 1\n/, '$1            true\n'), /does not require demo-transcripts to succeed/],
    ['npm ci with scripts', (t) => t.replace(/(working-directory: scripts\/demo\n {8}run: npm ci) --ignore-scripts/, '$1'), /without --ignore-scripts/],
    ['job gated on changes', (t) => t.replace('  demo-transcripts:\n    name: Demo transcripts\n', '  demo-transcripts:\n    name: Demo transcripts\n    needs: changes\n'), /must run for every change/],
    ['no secret files', (t) => t.replace('check "${secret_files[@]}" ', 'check '), /against the test keys/],
    ['e2e in the pure run', (t) => t.replace(" ! -name '*.e2e.test.mjs'", ''), /pure self-tests/],
    ['wider permissions', (t) => t.replace('  demo-transcripts:\n    name: Demo transcripts\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n', '  demo-transcripts:\n    name: Demo transcripts\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n      pull-requests: write\n'), /not permissions: contents: read/],
    ['job removed', (t) => t.replace('  demo-transcripts:\n', '  demo-transcripts-old:\n'), /no demo-transcripts job/],
    ['pull_request_target', (t) => t.replace('  pull_request:\n  workflow_dispatch:\n', '  pull_request_target:\n  workflow_dispatch:\n'), /ci\.yml uses pull_request_target/],
    ['pull_request_target added', (t) => t.replace('  workflow_dispatch:\n', '  workflow_dispatch:\n  pull_request_target:\n'), /ci\.yml uses pull_request_target/],
    // The milestone check (proposal 6.7).
    ['milestone check removed', (t) => t.replace('      - name: Check the milestones\n', '      - name: Check the milestones later\n'), /has 0 "Check the milestones" steps/],
    ['milestone check skipped after a failure', inCiStep('        if: success() || failure()\n', ''), /is not exactly if: success\(\) \|\| failure\(\)/],
    ['milestone check as a folded block', inCiStep('        run: |\n', '        run: >\n'), /is not exactly if: success\(\) \|\| failure\(\)/],
    ['milestone check in another directory', inCiStep('        shell: bash\n', '        shell: bash\n        working-directory: scripts\n'), /is not exactly if: success\(\) \|\| failure\(\)/],
    ['milestone check under job defaults', (t) => t.replace('  demo-transcripts:\n    name: Demo transcripts\n', '  demo-transcripts:\n    name: Demo transcripts\n    defaults:\n      run:\n        working-directory: scripts\n'), /demo-transcripts has job defaults/],
    ['milestone check that changes directory', inCiStep('          test -d tests/demo/golden\n', '          test -d tests/demo/golden\n          cd tests/demo/golden/..\n'), /"Check the milestones" step .* changes directory/],
    ['milestone check that pushd-es', inCiStep('          test -d tests/demo/golden\n', '          test -d tests/demo/golden && pushd scripts\n'), /changes directory/],
    ['milestone check without the golden directory test', inCiStep('          test -d tests/demo/golden\n', ''), /does not require tests\/demo\/golden/],
    ['milestone check without nullglob', inCiStep('          shopt -s nullglob dotglob\n', ''), /does not set nullglob and dotglob before its glob/],
    ['milestone check with nullglob after the glob', inCiStep('          shopt -s nullglob dotglob\n          milestones=(tests/demo/golden/*/)\n', '          milestones=(tests/demo/golden/*/)\n          shopt -s nullglob dotglob\n'), /does not set nullglob and dotglob before its glob/],
    ['milestone check with a wider glob', inCiStep('milestones=(tests/demo/golden/*/)', 'milestones=(tests/demo/golden/*/ tests/demo/*/)'), /golden milestones from tests\/demo\/golden\/\*\/ alone/],
    ['milestone check with a directory appended', inCiStep('          secret_files=()\n', '          secret_files=()\n          milestones+=(scripts/demo/sample)\n'), /golden milestones from tests\/demo\/golden\/\*\/ alone/],
    ['milestone check with the goldens emptied', inCiStep('          secret_files=()\n', '          secret_files=()\n          milestones=()\n'), /golden milestones from tests\/demo\/golden\/\*\/ alone/],
    ['milestone check with the goldens read from a list', inCiStep('milestones=(tests/demo/golden/*/)', 'mapfile -t milestones < list'), /golden milestones from tests\/demo\/golden\/\*\/ alone/],
    ['milestone check without the sample', inCiStep(' scripts/demo/sample/m1a "${milestones[@]}"', ' "${milestones[@]}"'), /does not run exactly, as its last command: node scripts\/demo\/transcript\.mjs check-milestone/],
    ['milestone check without the goldens', inCiStep(' scripts/demo/sample/m1a "${milestones[@]}"', ' scripts/demo/sample/m1a'), /does not run exactly/],
    ['milestone check without the keys', inCiStep('check-milestone "${secret_files[@]}" ', 'check-milestone '), /does not run exactly/],
    ['milestone check keys after &&', inCiStep('check-milestone "${secret_files[@]}" scripts/demo/sample/m1a "${milestones[@]}"', 'check-milestone scripts/demo/sample/m1a "${milestones[@]}" && echo "${secret_files[@]}"'), /does not run exactly/],
    ['milestone check failure hidden', inCiStep(' scripts/demo/sample/m1a "${milestones[@]}"\n', ' scripts/demo/sample/m1a "${milestones[@]}" || true\n'), /does not run exactly/],
    ['milestone check in the background', inCiStep(' scripts/demo/sample/m1a "${milestones[@]}"\n', ' scripts/demo/sample/m1a "${milestones[@]}" &\n'), /does not run exactly/],
    ['milestone check after true ||', inCiStep('          node scripts/demo/transcript.mjs check-milestone', '          true ||\n          node scripts/demo/transcript.mjs check-milestone'), /does not run exactly, as its last command/],
    ['milestone check inside if false', inCiStep(/( {10}node scripts\/demo\/transcript\.mjs check-milestone .*\n)/, '          if false; then\n$1          fi\n'), /does not run exactly, as its last command/],
    ['milestone check in an uncalled function', inCiStep(/( {10}node scripts\/demo\/transcript\.mjs check-milestone .*\n)/, '          check() {\n$1          }\n'), /does not run exactly, as its last command/],
    ['milestone check in a here-document', inCiStep('          node scripts/demo/transcript.mjs check-milestone', "          cat > /dev/null <<'EOF'\n          node scripts/demo/transcript.mjs check-milestone"), /has a here-document/],
    ['milestone check with an extra argument', inCiStep(' scripts/demo/sample/m1a "${milestones[@]}"', ' scripts/demo/sample/m1a "${milestones[@]}" --secret-env HOME'), /does not run exactly/],
    ['a second milestone check, without keys', inCiStep('          node scripts/demo/transcript.mjs check-milestone', '          node scripts/demo/transcript.mjs check-milestone scripts/demo/sample/m1a\n          node scripts/demo/transcript.mjs check-milestone'), /does not run exactly/],
    ['milestone check with no keys listed', inCiStep("-name '*.test-key.json'", "-name '*.nothing'"), /"Check the milestones" .* every \*\.test-key\.json/],
    ['milestone check with no keys not a failure', inCiStep(/(if \[ "\$\{#keys\[@\]\}" -eq 0 \]; then\n(?: {12}.*\n)*) {12}exit 1\n/, '$1            true\n'), /"Check the milestones" .* every \*\.test-key\.json/],
    ['milestone check with the keys emptied', inCiStep('          node scripts/demo/transcript.mjs check-milestone', '          secret_files=()\n          node scripts/demo/transcript.mjs check-milestone'), /"Check the milestones" .* every \*\.test-key\.json/],
    ['milestone check with one key only', inCiStep('          secret_files=()\n', '          keys=("${keys[0]}")\n          secret_files=()\n'), /"Check the milestones" .* every \*\.test-key\.json/],
    ['milestone check without the stray check', inCiStep(/ {10}if \[ "\$\{#strays\[@\]\}" -ne 0 \]; then\n(?: {12}.*\n)* {10}fi\n/, ''), /outside a milestone directory/],
    ['milestone check whose stray check does not fail', inCiStep(/(if \[ "\$\{#strays\[@\]\}" -ne 0 \]; then\n(?: {12}.*\n)*) {12}exit 1\n/, '$1            true\n'), /outside a milestone directory/],
    ['milestone check with a narrower stray find', inCiStep("find tests/demo/golden -name '*.jsonl'", "find tests/demo/golden -maxdepth 0 -name '*.jsonl'"), /outside a milestone directory/],
    ['milestone check with the strays emptied', inCiStep('          if [ "${#strays[@]}" -ne 0 ]; then\n', '          strays=()\n          if [ "${#strays[@]}" -ne 0 ]; then\n'), /outside a milestone directory/],
    // The whole script exactly (scriptDifference): each finding names the
    // first differing line, expected and found.
    ['milestone check after exit 0', inCiStep('          node scripts/demo/transcript.mjs check-milestone', '          exit 0\n          node scripts/demo/transcript.mjs check-milestone'), exactAt('the "Check the milestones" step of demo-transcripts', 17, CHECK_MILESTONE, 'exit 0')],
    ['milestone check with NODE_OPTIONS set', inCiStep('          secret_files=()\n', '          export NODE_OPTIONS=--require=./hook.cjs\n          secret_files=()\n'), exactAt('the "Check the milestones" step of demo-transcripts', 15, 'secret_files=()', 'export NODE_OPTIONS=--require=./hook.cjs')],
    ['milestone check script without its first line', inCiStep('          test -d tests/demo/golden\n', ''), exactAt('the "Check the milestones" step of demo-transcripts', 1, 'test -d tests/demo/golden', 'shopt -s nullglob dotglob')],
    ['milestone check with its two finds swapped', inCiStep(/( {10}mapfile -d '' strays.*\n)( {10}mapfile -d '' keys.*\n)/, '$2$1'), exactAt('the "Check the milestones" step of demo-transcripts', 4, STRAYS_FIND, KEYS_FIND)],
    ['milestone check with a word of an echo changed', inCiStep('Golden milestone directories: ', 'Golden milestone folders: '), /"Check the milestones" step of demo-transcripts is not exactly the approved script .*: at line 6 of its run block, expected "echo \\"Golden milestone directories: .*", found "echo \\"Golden milestone folders: /],
    ['milestone check with a line after the command', inCiStep(/( {10}node scripts\/demo\/transcript\.mjs check-milestone .*\n)/, '$1          echo checked\n'), exactAt('the "Check the milestones" step of demo-transcripts', 18, undefined, 'echo checked')],
    ['milestone check without its command', inCiStep(/ {10}node scripts\/demo\/transcript\.mjs check-milestone .*\n/, ''), exactAt('the "Check the milestones" step of demo-transcripts', undefined, CHECK_MILESTONE, undefined)],
    // Text that reads as a comment or a continuation but is not one to bash.
    ['milestone check after exit 0 behind a comment ending in a backslash', inCiStep('          node scripts/demo/transcript.mjs check-milestone', '          # the check \\\n          exit 0\n          node scripts/demo/transcript.mjs check-milestone'), exactAt('the "Check the milestones" step of demo-transcripts', 18, CHECK_MILESTONE, 'exit 0')],
    ['milestone check with exit 0 glued to an echo by a continuation', inCiStep('; test-key files: ${#keys[@]}"\n', '; test-key files: ${#keys[@]}"\\\n          #; exit 0\n'), /"Check the milestones" step of demo-transcripts is not exactly the approved script .*: at line 6 of its run block, expected "echo .*\$\{#keys\[@\]\}\\"", found "echo .*\$\{#keys\[@\]\}\\"#; exit 0" \(the approved script is CHECK_MILESTONE_SCRIPT /],
    ['milestone check with a stray pattern split inside single quotes', inCiStep("-name '*.jsonl' !", "-name '*.\\\n          jsonl' !"), /"Check the milestones" step of demo-transcripts is not exactly the approved script .*: at line 4 of its run block, expected "mapfile -d '' strays/],
    // GitHub substitutes ${{ }} in comment lines too (B1 of #245's review).
    ['an expression in a comment of the milestone check', inCiStep('          node scripts/demo/transcript.mjs check-milestone', `${EXPRESSION_COMMENT}          node scripts/demo/transcript.mjs check-milestone`), /demo-transcripts expands a \$\{\{ \}\} expression inside a script: "- name: Check the milestones"/],
    // YAML line breaks the line patterns do not see (B2).
    ['a CR in a comment after the milestone check', inCiStep(/( {10}node scripts\/demo\/transcript\.mjs check-milestone .*\n)/, '$1          # done\r          exit 0\n'), /^ci\.yml has a CR \(U\+000D\) on line [0-9]+, which YAML reads as a line break/],
    // A blank line of fewer than four blanks does not end a job (jobs()).
    ['a render after a two-blank line in another job', (t) => t.replace('      - name: Install stable Rust\n', '  \n      - name: Render\n        run: node scripts/demo/render.mjs x\n\n      - name: Install stable Rust\n'), /ci\.yml job rust renders the demo/],
    // A blank line of fewer than nine blanks does not end a run block (R1).
    ['an expression after a short blank line in a script', (t) => t.replace("          test -d tests/demo/golden\n          mapfile -d '' goldens", "          test -d tests/demo/golden\n    \n          echo \"${{ github.head_ref }}\"\n          mapfile -d '' goldens"), /demo-transcripts expands a \$\{\{ \}\} expression inside a script: "- name: Check the committed transcripts"/],
    // Nor does a comment line at any indent end a job (R2), nor a
    // tab-only line (J2).
    ['an expression in a step after a column-0 comment', inCiStep(/( {10}node scripts\/demo\/transcript\.mjs check-milestone .*\n)/, '$1# note\n      - name: Greet\n        run: echo "${{ github.head_ref }}"\n'), /demo-transcripts expands a \$\{\{ \}\} expression inside a script: "- name: Greet"/],
    ['a render after a column-0 comment in another job', (t) => t.replace('      - name: Install stable Rust\n', '# note\n      - name: Render\n        run: node scripts/demo/render.mjs x\n\n      - name: Install stable Rust\n'), /ci\.yml job rust renders the demo/],
    ['a render after a tab-only line in another job', (t) => t.replace('      - name: Install stable Rust\n', '\t\n      - name: Render\n        run: node scripts/demo/render.mjs x\n\n      - name: Install stable Rust\n'), /ci\.yml job rust renders the demo/],
    // YAML outside the subset read here (R3).
    ['an alias in ci.yml', inCiStep('        shell: bash\n', '        shell: *bash\n'), /^ci\.yml has an anchor, alias or tag \(&, \*, !\) on line [0-9]+/],
    ['an expression in the milestone check', inCiStep('          test -d tests/demo/golden\n', '          test -d tests/demo/golden\n          echo "${{ github.head_ref }}"\n'), /demo-transcripts expands a \$\{\{ \}\} expression inside a script/],
  ];
  for (const [name, mutate, expected] of ciMutants) {
    it(`ci.yml: ${name}`, () => {
      const mutated = mutate(CI);
      assert.notEqual(mutated, CI, 'the mutant changed nothing');
      assert.ok(ciProblems(mutated).some((p) => expected.test(p)), JSON.stringify(ciProblems(mutated)));
    });
  }

  // An expected pattern built only when it is tested.
  const lazy = (make) => ({ test: (p) => make().test(p) });
  // A step of demo.yml, for the mutants below.
  const demoStep = (name) => (t) => new RegExp(`^ {6}- name: ${name}\\n(?: {8}.*\\n|\\n)*`, 'm').exec(t)[0];
  const inStep = (name, from, to) => (t) => t.replace(demoStep(name)(t), demoStep(name)(t).replace(from, to));
  // Several edits, each in its step, each one required to change the text.
  const inStepAll = (t, edits) =>
    edits.reduce((acc, [name, from, to]) => {
      const next = inStep(name, from, to)(acc);
      assert.notEqual(next, acc, `${name}: ${from}`);
      return next;
    }, t);
  const SAMPLE_TAIL = ' --out "$RUNNER_TEMP/demo" --commit "$commit" "${secret_files[@]}"';
  const demoMutants = [
    ['pull_request_target', (t) => t.replace('  pull_request:\n', '  pull_request_target:\n'), /pull_request_target/],
    ['write permission at the top', (t) => t.replace('permissions:\n  contents: read\n', 'permissions:\n  contents: write\n'), /top-level permissions/],
    ['extra permission in the job', (t) => t.replace('    permissions:\n      contents: read\n', '    permissions:\n      contents: read\n      id-token: write\n'), /permissions block other than contents: read/],
    ['write-all', (t) => t.replace('    permissions:\n      contents: read\n', '    permissions: write-all\n'), /permissions block other than contents: read/],
    ['a secret', (t) => t.replace('      - name: Install demo dependencies\n', '      - name: Install demo dependencies\n        env:\n          TOKEN: ${{ secrets.GITHUB_TOKEN }}\n'), /reads a secret/],
    ['npm ci with scripts', (t) => t.replace('run: npm ci --ignore-scripts', 'run: npm ci'), /without --ignore-scripts/],
    ['upload tolerates no files', (t) => t.replace('if-no-files-found: error', 'if-no-files-found: warn'), /error on no files/],
    ['retention', (t) => t.replace('&& 7 || 90', '&& 7 || 400'), /retention/],
    ['wider trigger', (t) => t.replace('  pull_request:\n    paths:\n', '  pull_request:\n    branches: ["**"]\n    paths:\n'), /triggers/],
    ['inputs under workflow_dispatch', (t) => t.replace('  workflow_dispatch:\n', '  workflow_dispatch:\n    inputs:\n      milestone:\n        type: string\n'), /triggers/],
    ['a trigger after workflow_dispatch', (t) => t.replace('  workflow_dispatch:\n', '  workflow_dispatch:\n  schedule:\n    - cron: "0 3 * * *"\n'), /triggers/],
    ['inputs after a blank line', (t) => t.replace('  workflow_dispatch:\n', '  workflow_dispatch:\n\n    inputs:\n      milestone:\n        type: string\n'), /triggers/],
    ['a trigger after blank lines', (t) => t.replace('  workflow_dispatch:\n', '  workflow_dispatch:\n\n  \n  schedule:\n    - cron: "0 3 * * *"\n'), /triggers/],
    ['a trigger after two empty lines', (t) => t.replace('  workflow_dispatch:\n', '  workflow_dispatch:\n\n\n  schedule:\n    - cron: "0 3 * * *"\n'), /triggers/],
    ['a trigger after a tab-only line', (t) => t.replace('  workflow_dispatch:\n', '  workflow_dispatch:\n\t\n  schedule:\n    - cron: "0 3 * * *"\n'), /triggers/],
    ['no test keys listed', (t) => t.replace("find tests/conformance/fixtures -type f -name '*.test-key.json'", "find tests/conformance/fixtures -type f -name '*.nothing'"), /every \*\.test-key\.json/],
    ['no keys is not a failure', (t) => t.replace(/(if \[ "\$\{#keys\[@\]\}" -eq 0 \]; then\n(?: {12}.*\n)*) {12}exit 1\n/, '$1            true\n'), /failing when there is none/],
    ['check without keys', (t) => t.replace('transcript.mjs check "${secret_files[@]}" ', 'transcript.mjs check '), /checks the transcripts without the test keys/],
    ['render without keys', (t) => t.replace(SAMPLE_TAIL, ' --out "$RUNNER_TEMP/demo" --commit "$commit"'), /"Render the sample" renders without the test keys/],
    ['milestone render without keys', inStep('Render the milestones', ' --commit "$commit" "${secret_files[@]}"', ' --commit "$commit"'), /"Render the milestones" renders without the test keys/],
    ['milestone render with the keys emptied', inStep('Render the milestones', '          commit=$(<', '          secret_files=()\n          commit=$(<'), /"Render the milestones" renders without the test keys/],
    ['e2e without DEMO_KEEP_RAW', (t) => t.replace('      - name: End-to-end test of the renderer\n        env:\n          DEMO_KEEP_RAW: ${{ runner.temp }}/demo-raw\n', '      - name: End-to-end test of the renderer\n'), /"End-to-end test of the renderer" does not set DEMO_KEEP_RAW/],
    ['render without DEMO_KEEP_RAW', (t) => t.replace(/( {6}- name: Render the sample\n {8}if: .*\n {8}shell: bash\n) {8}env:\n {10}DEMO_KEEP_RAW: .*\n/, '$1'), /"Render the sample" does not set DEMO_KEEP_RAW/],
    ['milestone render without DEMO_KEEP_RAW', (t) => t.replace(/( {6}- name: Render the milestones\n {8}if: .*\n {8}shell: bash\n) {8}env:\n {10}DEMO_KEEP_RAW: .*\n/, '$1'), /"Render the milestones" does not set DEMO_KEEP_RAW/],
    ['raw upload always', (t) => t.replace('        if: failure()\n', ''), /raw recordings only on failure/],
    ['raw upload under the video name', (t) => t.replace('name: demo-raw-recordings-${{ github.run_attempt }}', 'name: demo-videos-${{ github.run_attempt }}'), /raw recordings only on failure/],
    ['raw upload kept long', (t) => t.replace('          retention-days: 3\n', '          retention-days: 90\n'), /raw recordings only on failure/],
    ['raw upload from a branch', inStep('Upload the raw recordings of failed renders', 'actions/upload-artifact@v7', 'actions/upload-artifact@main'), /raw recordings with actions\/upload-artifact@v<N>/],
    ['raw upload errors when empty', (t) => t.replace('if-no-files-found: ignore', 'if-no-files-found: error'), /raw recordings only on failure/],
    ['sample milestone rendered', (t) => t.replace('node scripts/demo/render.mjs scripts/demo/sample/sample.transcript.jsonl ', 'node scripts/demo/render.mjs --milestone scripts/demo/sample/m1a '), /renders the sample milestone/],
    ['sample milestone rendered beside the sample', (t) => t.replace('render.mjs scripts/demo/sample/sample.transcript.jsonl ', 'render.mjs scripts/demo/sample/sample.transcript.jsonl --milestone scripts/demo/sample/m1a/ '), /renders the sample milestone/],
    // The publication command split over shell continuation lines: the
    // sample milestone sits on a line that does not hold render.mjs.
    [
      'sample milestone on a continuation line',
      (t) => t.replace('render.mjs scripts/demo/sample/sample.transcript.jsonl ', 'render.mjs scripts/demo/sample/sample.transcript.jsonl \\\n            --milestone scripts/demo/sample/m1a \\\n            '),
      /renders the sample milestone/,
    ],
    [
      'sample milestone two continuation lines down',
      (t) => t.replace('render.mjs scripts/demo/sample/sample.transcript.jsonl ', 'render.mjs \\\n            scripts/demo/sample/sample.transcript.jsonl \\\n            --milestone scripts/demo/sample/m1a/ '),
      /renders the sample milestone/,
    ],
    // The milestone render: tests/demo/golden/*/ only (6.7).
    ['sample milestone after the goldens', inStep('Render the milestones', '--milestone "${milestones[@]}" --out', '--milestone "${milestones[@]}" scripts/demo/sample/m1a --out'), /"Render the milestones" does not run exactly/],
    ['sample milestone at the end of the render', inStep('Render the milestones', ' "${secret_files[@]}"\n', ' "${secret_files[@]}" scripts/demo/sample/m1a\n'), /"Render the milestones" does not run exactly/],
    ['sample milestone through the glob', inStep('Render the milestones', 'milestones=(tests/demo/golden/*/)', 'milestones=(tests/demo/golden/*/ scripts/demo/sample/*/)'), /"Render the milestones" does not take its milestones from tests\/demo\/golden\/\*\/ alone/],
    ['sample milestone appended', inStep('Render the milestones', '          echo "Golden', '          milestones+=(scripts/demo/sample/m1a)\n          echo "Golden'), /"Render the milestones" does not take its milestones from tests\/demo\/golden\/\*\/ alone/],
    ['milestones from another glob', inStep('Render the milestones', 'milestones=(tests/demo/golden/*/)', 'milestones=(tests/demo/*/*/)'), /does not take its milestones from tests\/demo\/golden\/\*\/ alone/],
    ['milestones read from a list', inStep('Render the milestones', 'milestones=(tests/demo/golden/*/)', 'mapfile -t milestones < "$RUNNER_TEMP/list"'), /does not take its milestones from tests\/demo\/golden\/\*\/ alone/],
    ['milestones without nullglob', inStep('Render the milestones', '          shopt -s nullglob dotglob\n', ''), /does not take its milestones from tests\/demo\/golden\/\*\/ alone/],
    ['a literal milestone directory', inStep('Render the milestones', '--milestone "${milestones[@]}"', '--milestone tests/demo/golden/m1a/'), /"Render the milestones" does not run exactly/],
    ['milestone render failure hidden', inStep('Render the milestones', ' "${secret_files[@]}"\n', ' "${secret_files[@]}" || true\n'), /"Render the milestones" does not run exactly/],
    ['milestone render in the background', inStep('Render the milestones', ' "${secret_files[@]}"\n', ' "${secret_files[@]}" &\n'), /"Render the milestones" does not run exactly/],
    ['sample render failure hidden', inStep('Render the sample', ' "${secret_files[@]}"\n', ' "${secret_files[@]}" || true\n'), /"Render the sample" does not run exactly/],
    ['sample render followed by true', inStep('Render the sample', ' "${secret_files[@]}"\n', ' "${secret_files[@]}"; true\n'), /"Render the sample" does not run exactly/],
    // The approved command must be the last one, and not joined to the one
    // before: each of these skips it while it still reads as approved.
    ['milestone render after true ||', inStep('Render the milestones', '          node scripts/demo/render.mjs --milestone', '          true ||\n          node scripts/demo/render.mjs --milestone'), /"Render the milestones" does not run exactly, as its last command/],
    ['milestone render after false &&', inStep('Render the milestones', '          node scripts/demo/render.mjs --milestone', '          false &&\n          node scripts/demo/render.mjs --milestone'), /"Render the milestones" does not run exactly, as its last command/],
    ['milestone render after a pipe', inStep('Render the milestones', '          node scripts/demo/render.mjs --milestone', '          echo |\n          node scripts/demo/render.mjs --milestone'), /"Render the milestones" does not run exactly, as its last command/],
    ['milestone render inside if false', inStep('Render the milestones', /( {10}node scripts\/demo\/render\.mjs --milestone .*\n)/, '          if false; then\n$1          fi\n'), /"Render the milestones" does not run exactly, as its last command/],
    ['milestone render in an uncalled function', inStep('Render the milestones', /( {10}node scripts\/demo\/render\.mjs --milestone .*\n)/, '          render() {\n$1          }\n'), /"Render the milestones" does not run exactly, as its last command/],
    ['milestone render in a here-document', inStep('Render the milestones', '          node scripts/demo/render.mjs --milestone', "          cat > /dev/null <<'EOF'\n          node scripts/demo/render.mjs --milestone"), /"Render the milestones" has a here-document/],
    ['sample render after true ||', inStep('Render the sample', '          node scripts/demo/render.mjs', '          true ||\n          node scripts/demo/render.mjs'), /"Render the sample" does not run exactly, as its last command/],
    ['sample render inside if false', inStep('Render the sample', /( {10}node scripts\/demo\/render\.mjs .*\n)/, '          if false; then\n$1          fi\n'), /"Render the sample" does not run exactly, as its last command/],
    // The whole scripts exactly (scriptDifference).
    ['milestone render after exit 0', inStep('Render the milestones', '          node scripts/demo/render.mjs --milestone', '          exit 0\n          node scripts/demo/render.mjs --milestone'), exactAt('demo.yml step "Render the milestones"', 10, RENDER_MILESTONES, 'exit 0')],
    ['sample render after exit 0', inStep('Render the sample', '          node scripts/demo/render.mjs', '          exit 0\n          node scripts/demo/render.mjs'), exactAt('demo.yml step "Render the sample"', 3, RENDER_SAMPLE, 'exit 0')],
    ['milestone render after set +e', inStep('Render the milestones', '          node scripts/demo/render.mjs --milestone', '          set +e\n          node scripts/demo/render.mjs --milestone'), exactAt('demo.yml step "Render the milestones"', 10, RENDER_MILESTONES, 'set +e')],
    ['sample render after an echo', inStep('Render the sample', '          node scripts/demo/render.mjs', '          echo "Rendering the sample"\n          node scripts/demo/render.mjs'), exactAt('demo.yml step "Render the sample"', 3, RENDER_SAMPLE, 'echo "Rendering the sample"')],
    ['milestone render script without nullglob', inStep('Render the milestones', '          shopt -s nullglob dotglob\n', ''), exactAt('demo.yml step "Render the milestones"', 3, 'shopt -s nullglob dotglob', 'milestones=(tests/demo/golden/*/)')],
    ['milestone render with its two reads swapped', inStep('Render the milestones', /( {10}mapfile -d '' secret_files.*\n)( {10}commit=.*\n)/, '$2$1'), exactAt('demo.yml step "Render the milestones"', 1, SECRET_FILES_READ, COMMIT_READ)],
    ['milestone render with a word of an echo changed', inStep('Render the milestones', 'nothing to render', 'nothing to do'), exactAt('demo.yml step "Render the milestones"', 7, 'echo "No golden milestone directory yet: nothing to render"', 'echo "No golden milestone directory yet: nothing to do"')],
    ['sample render with two words glued by a continuation', inStep('Render the sample', 'sample.transcript.jsonl --out', 'sample.transcript.jsonl\\\n          --out'), /"Render the sample" is not exactly the approved script .*: at line 3 of its run block, expected "node .*sample\.transcript\.jsonl --out .*", found "node .*sample\.transcript\.jsonl--out /],
    ['milestone render with exit 0 glued to an echo by a continuation', inStep('Render the milestones', 'directories: ${#milestones[@]}"\n', 'directories: ${#milestones[@]}"\\\n          #; exit 0\n'), exactAt('demo.yml step "Render the milestones"', 5, 'echo "Golden milestone directories: ${#milestones[@]}"', 'echo "Golden milestone directories: ${#milestones[@]}"#; exit 0')],
    // `)#` starts no comment to bash (N1): the text after it is compared.
    ['sample render with exit 0 glued to a )', inStep('Render the sample', `${COMMIT_READ}\n`, `${COMMIT_READ}#; exit 0\n`), exactAt('demo.yml step "Render the sample"', 2, COMMIT_READ, `${COMMIT_READ}#; exit 0`)],
    // A comment glued to an operator still leaves the operator (N3).
    ['milestone render after false &&#x', inStep('Render the milestones', '          node scripts/demo/render.mjs --milestone', '          false &&#x\n          node scripts/demo/render.mjs --milestone'), /"Render the milestones" does not run exactly, as its last command/],
    // GitHub substitutes ${{ }} in comment lines too (B1).
    ['an expression in a comment of the sample render', inStep('Render the sample', '          node scripts/demo/render.mjs', `${EXPRESSION_COMMENT}          node scripts/demo/render.mjs`), /demo\.yml expands a \$\{\{ \}\} expression inside a script: "- name: Render the sample"/],
    ['an expression in a comment of the milestone render', inStep('Render the milestones', '          node scripts/demo/render.mjs --milestone', `${EXPRESSION_COMMENT}          node scripts/demo/render.mjs --milestone`), /demo\.yml expands a \$\{\{ \}\} expression inside a script: "- name: Render the milestones"/],
    // YAML line breaks the line patterns do not see (B2): refused whole.
    ['a NEL in a comment before the milestone render', inStep('Render the milestones', '          node scripts/demo/render.mjs --milestone', '          # render\u0085          exit 0\n          node scripts/demo/render.mjs --milestone'), /^demo\.yml has a NEL \(U\+0085\) on line [0-9]+, which YAML reads as a line break/],
    ['a CR in a comment after the sample render', inStep('Render the sample', /( {10}node scripts\/demo\/render\.mjs .*\n)/, '$1          # done\r          rm -f "$RUNNER_TEMP/demo/SHA256SUMS"\n'), /^demo\.yml has a CR \(U\+000D\) on line [0-9]+, which YAML reads as a line break/],
    ['a CR line before another trigger', (t) => t.replace('  workflow_dispatch:\n', '  workflow_dispatch:\n\r  schedule:\n    - cron: "0 3 * * *"\n'), /^demo\.yml has a CR \(U\+000D\) on line [0-9]+/],
    ['an LS before another trigger', (t) => t.replace('  workflow_dispatch:\n', '  workflow_dispatch:\u2028  schedule:\n    - cron: "0 3 * * *"\n'), /^demo\.yml has an LS \(U\+2028\) on line [0-9]+/],
    ['a PS before another trigger', (t) => t.replace('  workflow_dispatch:\n', '  workflow_dispatch:\u2029  schedule:\n    - cron: "0 3 * * *"\n'), /^demo\.yml has a PS \(U\+2029\) on line [0-9]+/],
    // A blank line of fewer than nine blanks does not end a run block (R1).
    ['an expression after a short blank line in a script', inStep('Check the transcripts', '          node scripts/demo/transcript.mjs check', '  \n          echo "${{ github.event.pull_request.title }}"\n          node scripts/demo/transcript.mjs check'), /demo\.yml expands a \$\{\{ \}\} expression inside a script: "- name: Check the transcripts"/],
    // YAML outside the subset read here (R3), each its own finding.
    ['an escaped quoted key', (t) => t.replace('      - name: Install demo dependencies\n', '      - name: x\n        "u\\x73es": someone/x@main\n\n      - name: Install demo dependencies\n'), /^demo\.yml has a double-quoted scalar with a backslash or over several lines on line [0-9]+/],
    ['a ? uses key', (t) => t.replace('      - name: Install demo dependencies\n', '      - name: x\n        ? uses\n        : someone/x@main\n\n      - name: Install demo dependencies\n'), /^demo\.yml has a \? key on line [0-9]+/],
    ['an escaped expression in a double-quoted run', (t) => t.replace('      - name: Install demo dependencies\n', '      - name: x\n        run: "echo \\x24{{ github.head_ref }}"\n\n      - name: Install demo dependencies\n'), /^demo\.yml has a double-quoted scalar with a backslash/],
    ['a double-quoted run over two lines', (t) => t.replace('      - name: Install demo dependencies\n', '      - name: x\n        run: "echo\n          \\x24{{ github.head_ref }}"\n\n      - name: Install demo dependencies\n'), /^demo\.yml has a double-quoted scalar with a backslash or over several lines/],
    ['an anchor and an alias', (t) => t.replace('permissions:\n  contents: read\n', 'permissions:\n  contents: read\nx-inj: &inj "echo ${{ github.head_ref }}"\n').replace('      - name: Install demo dependencies\n', '      - name: x\n        run: *inj\n\n      - name: Install demo dependencies\n'), /^demo\.yml has an anchor, alias or tag \(&, \*, !\) on line [0-9]+/],
    ['a tag', inStep('Render the sample', '        shell: bash\n', '        shell: !!str bash\n'), /^demo\.yml has an anchor, alias or tag/],
    ['an anchor', inStep('Render the sample', '        shell: bash\n', '        shell: &sh bash\n'), /^demo\.yml has an anchor, alias or tag/],
    ['a second render command in the milestone step', inStep('Render the milestones', '          node scripts/demo/render.mjs --milestone', '          node scripts/demo/render.mjs --milestone tests/demo/golden/m1a --out "$RUNNER_TEMP/demo"\n          node scripts/demo/render.mjs --milestone'), /"Render the milestones" does not run exactly/],
    ['milestone render in a third step', (t) => t.replace('      - name: Verify the checksums\n', '      - name: Render more\n        shell: bash\n        run: node scripts/demo/render.mjs --milestone tests/demo/golden/m1a/ --out "$RUNNER_TEMP/demo"\n\n      - name: Verify the checksums\n'), /runs render\.mjs outside the steps/],
    ['milestone render step renamed', (t) => t.replace('      - name: Render the milestones\n', '      - name: Render the golden milestones\n'), /has 0 "Render the milestones" steps|runs render\.mjs outside the steps/],
    ['the sample copied into the goldens', (t) => t.replace('      - name: Render the milestones\n', '      - name: Prepare\n        run: cp -r scripts/demo/sample/m1a tests/demo/golden/\n\n      - name: Render the milestones\n'), /names scripts\/demo\/sample other than the sample transcript/],
    // The render steps' shape: the pins above cannot be dodged.
    ['milestone render after a cancel', inStep('Render the milestones', '        if: ${{ !cancelled() }}\n', '        if: always()\n'), /"Render the milestones" is not exactly if: \$\{\{ !cancelled\(\) \}\}/],
    ['sample render only on success', inStep('Render the sample', '        if: ${{ !cancelled() }}\n', ''), /"Render the sample" is not exactly if: \$\{\{ !cancelled\(\) \}\}/],
    ['milestone render as a folded block', inStep('Render the milestones', '        run: |\n', '        run: >\n'), /"Render the milestones" is not exactly/],
    ['sample render as a folded block', inStep('Render the sample', '        run: |\n', '        run: >-\n'), /"Render the sample" is not exactly/],
    ['milestone render in another directory', inStep('Render the milestones', '        shell: bash\n', '        shell: bash\n        working-directory: scripts/demo/sample/..\n'), /"Render the milestones" is not exactly/],
    ['sample render in another directory', inStep('Render the sample', '        run: |\n', '        working-directory: scripts\n        run: |\n'), /"Render the sample" is not exactly/],
    ['render steps under job defaults', (t) => t.replace('    timeout-minutes:', '    defaults:\n      run:\n        working-directory: scripts\n    timeout-minutes:'), /demo\.yml has defaults/],
    ['milestone render with another shell', inStep('Render the milestones', '        shell: bash\n', '        shell: bash -c "cd scripts && bash {0}"\n'), /"Render the milestones" is not exactly/],
    ['milestone render with BASH_ENV', inStep('Render the milestones', '          DEMO_KEEP_RAW: ${{ runner.temp }}/demo-raw\n', '          DEMO_KEEP_RAW: ${{ runner.temp }}/demo-raw\n          BASH_ENV: scripts/demo/env.sh\n'), /"Render the milestones" is not exactly/],
    ['milestone render after cd', inStep('Render the milestones', '          shopt -s nullglob dotglob\n', '          cd scripts/demo/sample/..\n          shopt -s nullglob dotglob\n'), /"Render the milestones" changes directory/],
    ['milestone render after a subshell cd', inStep('Render the milestones', '          node scripts/demo/render.mjs', '          (cd scripts; true) && node scripts/demo/render.mjs'), /"Render the milestones" changes directory/],
    ['sample render after pushd', inStep('Render the sample', '          commit=$(<', '          pushd tests && popd\n          commit=$(<'), /"Render the sample" changes directory/],
    // The commit (6.4): the head of the pull request, checked out and named.
    ['checkout of the merge commit', (t) => t.replace(`          ref: ${COMMIT_EXPRESSION}\n`, ''), /does not check out exactly the commit it names/],
    ['checkout of github.sha', (t) => t.replace(`          ref: ${COMMIT_EXPRESSION}\n`, '          ref: ${{ github.sha }}\n'), /does not check out exactly the commit it names/],
    ['checkout of the merge commit sha', (t) => t.replace(`          ref: ${COMMIT_EXPRESSION}\n`, '          ref: ${{ github.event.pull_request.merge_commit_sha || github.sha }}\n'), /does not check out exactly the commit it names/],
    ['checkout of a branch', (t) => t.replace('actions/checkout@v7', 'actions/checkout@main'), /does not check out exactly the commit it names/],
    ['checkout of a commit of the action', (t) => t.replace('actions/checkout@v7', 'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683'), /does not check out exactly the commit it names/],
    ['checkout of a minor tag', (t) => t.replace('actions/checkout@v7', 'actions/checkout@v7.1'), /does not check out exactly the commit it names/],
    // Every action (3): GitHub's own, at a major tag.
    ['setup-node from a branch', (t) => t.replace('actions/setup-node@v7', 'actions/setup-node@main'), /uses an action that is not actions\/<name>@v<N>: "actions\/setup-node@main"/],
    ['setup-node with no ref', (t) => t.replace('actions/setup-node@v7', 'actions/setup-node'), /uses an action that is not actions\/<name>@v<N>/],
    ['setup-node at a commit', (t) => t.replace('actions/setup-node@v7', 'actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020'), /uses an action that is not actions\/<name>@v<N>/],
    ['setup-node at a minor tag', (t) => t.replace('actions/setup-node@v7', 'actions/setup-node@v7.1'), /uses an action that is not actions\/<name>@v<N>/],
    ['setup-node of another owner', (t) => t.replace('actions/setup-node@v7', 'someone/setup-node@v7'), /uses an action that is not actions\/<name>@v<N>/],
    ['a local action', (t) => t.replace('actions/setup-node@v7', './.github/actions/setup'), /uses an action that is not actions\/<name>@v<N>/],
    ['a docker action', (t) => t.replace('actions/setup-node@v7', 'docker://node:24'), /uses an action that is not actions\/<name>@v<N>/],
    // `uses` as a key in any other spelling (N2).
    ...[
      ['an indented uses', '      -   uses: actions/setup-node@main\n'],
      ['a uses with a blank before its colon', '      - name: x\n        uses : actions/setup-node@main\n'],
      ['a quoted uses', '      - name: x\n        "uses": actions/setup-node@main\n'],
      ['a uses in a flow mapping', '      - { uses: actions/setup-node@main }\n'],
      ['a uses in a flow mapping with no blank', '      - {uses: actions/setup-node@main}\n'],
    ].map(([name, step]) => [name, (t) => t.replace('      - name: Install demo dependencies\n', `${step}\n      - name: Install demo dependencies\n`), /demo\.yml has a uses key not written as "uses: <action>"/]),
    ['video upload from a branch', inStep('Upload the videos', 'actions/upload-artifact@v7', 'actions/upload-artifact@main'), /uses an action that is not actions\/<name>@v<N>: "actions\/upload-artifact@main"/],
    ['checkout with persisted credentials', (t) => t.replace('          persist-credentials: false\n', '          persist-credentials: true\n'), /does not check out exactly the commit it names/],
    ['a second checkout', (t) => t.replace('      - name: Name the rendered commit\n', '      - uses: actions/checkout@v7\n        with:\n          persist-credentials: false\n\n      - name: Name the rendered commit\n'), /does not check out exactly the commit it names/],
    ['commit from github.sha alone', (t) => t.replace(`          COMMIT_SHA: ${COMMIT_EXPRESSION}\n`, '          COMMIT_SHA: ${{ github.sha }}\n'), /does not name the rendered commit exactly as approved/],
    ['commit from the head ref', (t) => t.replace(`          COMMIT_SHA: ${COMMIT_EXPRESSION}\n`, '          COMMIT_SHA: ${{ github.head_ref }}\n'), /does not name the rendered commit exactly as approved/],
    ['commit not compared with the checkout', (t) => t.replace(/ {10}if \[ "\$\(git rev-parse HEAD\)" != "\$COMMIT_SHA" \]; then\n.*\n.*\n {10}fi\n/, ''), /does not name the rendered commit exactly as approved/],
    ['commit not validated', (t) => t.replace('[[ "$commit" =~ ^[0-9a-f]{7,12}$ ]]', '[[ "$commit" =~ ^.+$ ]]'), /does not name the rendered commit exactly as approved/],
    ['commit of 40 digits', (t) => t.replace('${COMMIT_SHA:0:12}', '${COMMIT_SHA}'), /does not name the rendered commit exactly as approved/],
    ['commit step removed', (t) => t.replace(/ {6}- name: Name the rendered commit\n(?: {8}.*\n)*\n/, ''), /does not name the rendered commit exactly as approved/],
    ['commit spliced into the script', (t) => t.replace('commit="${COMMIT_SHA:0:12}"', 'commit="${{ github.event.pull_request.head.sha }}"'), /expands a \$\{\{ \}\} expression inside a script/],
    ['commit spliced into a render', inStep('Render the milestones', '--commit "$commit"', '--commit ${{ github.event.pull_request.head.sha }}'), /expands a \$\{\{ \}\} expression inside a script/],
    ['an expression in another script', inStep('Check the transcripts', '          mapfile', '          echo "${{ github.event.pull_request.title }}"\n          mapfile'), /expands a \$\{\{ \}\} expression inside a script/],
    ['milestone render without the commit', inStep('Render the milestones', ' --commit "$commit"', ''), /"Render the milestones" does not run exactly|does not pass the commit/],
    ['sample render with its own commit', inStep('Render the sample', '          commit=$(<"$RUNNER_TEMP/demo-commit")\n', '          commit=$(<"$RUNNER_TEMP/demo-commit")\n          commit=0123456789ab\n'), /"Render the sample" does not pass the commit/],
    ['milestone render without reading the commit', inStep('Render the milestones', '          commit=$(<"$RUNNER_TEMP/demo-commit")\n', ''), /"Render the milestones" does not pass the commit/],
    // Verify and upload (6.7).
    ['verify only on success', inStep('Verify the checksums', '        if: ${{ !cancelled() }}\n', ''), /does not verify SHA256SUMS exactly as approved/],
    ['verify elsewhere', inStep('Verify the checksums', 'working-directory: ${{ runner.temp }}/demo\n', 'working-directory: ${{ runner.temp }}\n'), /does not verify SHA256SUMS/],
    ['verify without its id', inStep('Verify the checksums', '        id: verify\n', ''), /does not verify SHA256SUMS exactly as approved/],
    ['verify that continues on error', inStep('Verify the checksums', '        id: verify\n', '        id: verify\n        continue-on-error: true\n'), /"Verify the checksums" continues on error/],
    ['verify of another file', inStep('Verify the checksums', 'sha256sum --strict -c SHA256SUMS', 'sha256sum --strict -c SHA256SUMS || true'), /does not verify SHA256SUMS exactly as approved/],
    // Upload only what passed the check (F2 of #243's review).
    ['upload after a failed check', inStep('Upload the videos', " && steps.verify.outcome == 'success' }}", ' }}'), /does not run only after a passing checksum check/],
    ['upload only on success', inStep('Upload the videos', "        if: ${{ !cancelled() && steps.verify.outcome == 'success' }}\n", ''), /does not run only after a passing checksum check/],
    ['upload on the conclusion', inStep('Upload the videos', 'steps.verify.outcome', 'steps.verify.conclusion'), /does not run only after a passing checksum check/],
    ['upload unless the check failed', inStep('Upload the videos', "steps.verify.outcome == 'success'", "steps.verify.outcome != 'failure'"), /does not run only after a passing checksum check/],
    ['upload even after a cancel', inStep('Upload the videos', "${{ !cancelled() && steps.verify.outcome == 'success' }}", "${{ always() && steps.verify.outcome == 'success' }}"), /does not run only after a passing checksum check/],
    ['upload without the manifests', (t) => t.replace('            ${{ runner.temp }}/demo/*.milestone.json\n', ''), /does not upload exactly/],
    ['upload without the videos', (t) => t.replace('            ${{ runner.temp }}/demo/*.mp4\n', ''), /does not upload exactly/],
    ['upload of the staging directories', (t) => t.replace('            ${{ runner.temp }}/demo/SHA256SUMS\n', '            ${{ runner.temp }}/demo/SHA256SUMS\n            ${{ runner.temp }}/demo/.staging-*\n'), /does not upload exactly/],
    ['upload of everything below', (t) => t.replace('            ${{ runner.temp }}/demo/*.vtt\n', '            ${{ runner.temp }}/demo/**/*.vtt\n'), /does not upload exactly/],
    // The timeout (6.5), whatever golden milestones are committed. The value
    // is computed when the test runs (lazily), so a golden directory that
    // cannot be timed fails these tests alone, not the whole file.
    ['a longer timeout', (t) => t.replace(/^ {4}timeout-minutes: [0-9]+$/m, `    timeout-minutes: ${expectedTimeoutMinutes() + 1}`), lazy(() => new RegExp(`timeout-minutes is ${expectedTimeoutMinutes() + 1}, not ${expectedTimeoutMinutes()} `))],
    ['a shorter timeout', (t) => t.replace(/^ {4}timeout-minutes: [0-9]+$/m, `    timeout-minutes: ${expectedTimeoutMinutes() - 1}`), lazy(() => new RegExp(`timeout-minutes is ${expectedTimeoutMinutes() - 1}, not ${expectedTimeoutMinutes()} `))],
    ['no timeout', (t) => t.replace(/^ {4}timeout-minutes: [0-9]+\n/m, ''), /timeout-minutes is missing, not [0-9]+ /],
  ];
  for (const [name, mutate, expected] of demoMutants) {
    it(`demo.yml: ${name}`, () => {
      const mutated = mutate(DEMO);
      assert.notEqual(mutated, DEMO, 'the mutant changed nothing');
      assert.ok(demoProblems(mutated).some((p) => expected.test(p)), JSON.stringify(demoProblems(mutated)));
    });
  }

  // A milestone PR adds a golden directory (here the sample milestone
  // alone, to a workflow at 15): the timeout is then too short, and the
  // raised one passes.
  it('demo.yml: a golden milestone added without raising the timeout', () => {
    const root = goldenWithSample();
    const expected = expectedTimeoutMinutes(root);
    assert.ok(expected > 15);
    const before = DEMO.replace(/^ {4}timeout-minutes: [0-9]+$/m, '    timeout-minutes: 15');
    assert.ok(demoProblems(before, { goldenRoot: root }).some((p) => new RegExp(`timeout-minutes is 15, not ${expected} `).test(p)), JSON.stringify(demoProblems(before, { goldenRoot: root })));
    const raised = before.replace(/^ {4}timeout-minutes: 15$/m, `    timeout-minutes: ${expected}`);
    assert.notEqual(raised, before);
    assert.deepEqual(demoProblems(raised, { goldenRoot: root }), []);
  });

  it('demo.yml: a golden directory that cannot be timed is a finding', () => {
    const root = mkdtempSync(join(TMP, 'golden-'));
    mkdirSync(join(root, 'm9'));
    assert.ok(demoProblems(DEMO, { goldenRoot: root }).some((p) => /a golden milestone could not be timed/.test(p)));
  });

  // Passing fixtures: the approved commands split over continuation lines
  // (the sample transcript and the test keys only) are not findings.
  const split = (t) =>
    t
      .replace(`node scripts/demo/render.mjs scripts/demo/sample/sample.transcript.jsonl${SAMPLE_TAIL}`, 'node scripts/demo/render.mjs \\\n            scripts/demo/sample/sample.transcript.jsonl \\\n            --out "$RUNNER_TEMP/demo" --commit "$commit" \\\n            "${secret_files[@]}"')
      .replace('node scripts/demo/transcript.mjs check "${secret_files[@]}" scripts/demo/sample/sample.transcript.jsonl', 'node scripts/demo/transcript.mjs check \\\n            "${secret_files[@]}" \\\n            scripts/demo/sample/sample.transcript.jsonl')
      .replace('node scripts/demo/render.mjs --milestone "${milestones[@]}" --out', 'node scripts/demo/render.mjs --milestone \\\n            "${milestones[@]}" \\\n            --out');

  it('demo.yml: the approved check and renders, each over continuation lines, pass', () => {
    const mutated = split(DEMO);
    assert.equal(mutated.split('\\\n').length - 1, 7, 'every command was split');
    assert.deepEqual(demoProblems(mutated), []);
  });

  const splitMutants = [
    ['split render without keys', (t) => split(t).replace(' \\\n            "${secret_files[@]}"\n', '\n'), /renders without the test keys/],
    ['split check without keys', (t) => split(t).replace('check \\\n            "${secret_files[@]}" \\\n', 'check \\\n'), /checks the transcripts without the test keys/],
    // The keys in another command of the same step do not count.
    ['render keys moved to another command', (t) => t.replace(`${SAMPLE_TAIL}\n`, ' --out "$RUNNER_TEMP/demo" --commit "$commit"\n          echo "${secret_files[@]}"\n'), /renders without the test keys/],
    ['check keys moved to another command', (t) => t.replace('transcript.mjs check "${secret_files[@]}" scripts/demo/sample/sample.transcript.jsonl', 'transcript.mjs check scripts/demo/sample/sample.transcript.jsonl\n          echo "${secret_files[@]}"'), /checks the transcripts without the test keys/],
    ['split render of the sample milestone with the keys', (t) => split(t).replace('            scripts/demo/sample/sample.transcript.jsonl \\\n            --out', '            scripts/demo/sample/m1a \\\n            --out'), /renders the sample milestone/],
    ['split milestone render with the sample milestone', (t) => split(t).replace('            "${milestones[@]}" \\\n', '            "${milestones[@]}" \\\n            scripts/demo/sample/m1a \\\n'), /"Render the milestones" does not run exactly/],
    // The keys in another simple command of the same line (after `&&`,
    // `||`, `;` or `|`), or in a trailing comment, do not count either.
    ['check keys after &&', (t) => t.replace('transcript.mjs check "${secret_files[@]}" scripts/demo/sample/sample.transcript.jsonl', 'transcript.mjs check scripts/demo/sample/sample.transcript.jsonl && echo "${secret_files[@]}"'), /checks the transcripts without the test keys/],
    ['check keys in a trailing comment', (t) => t.replace('transcript.mjs check "${secret_files[@]}" scripts/demo/sample/sample.transcript.jsonl', 'transcript.mjs check scripts/demo/sample/sample.transcript.jsonl # "${secret_files[@]}"'), /checks the transcripts without the test keys/],
    ['check keys after ||', (t) => t.replace('transcript.mjs check "${secret_files[@]}" scripts/demo/sample/sample.transcript.jsonl', 'transcript.mjs check scripts/demo/sample/sample.transcript.jsonl || true "${secret_files[@]}"'), /checks the transcripts without the test keys/],
    ['render keys after &&', (t) => t.replace(SAMPLE_TAIL, ' --out "$RUNNER_TEMP/demo" --commit "$commit" && echo "${secret_files[@]}"'), /renders without the test keys/],
    ['render keys in a trailing comment', (t) => t.replace(SAMPLE_TAIL, ' --out "$RUNNER_TEMP/demo" --commit "$commit" # "${secret_files[@]}"'), /renders without the test keys/],
    ['render keys after ||', (t) => t.replace(SAMPLE_TAIL, ' --out "$RUNNER_TEMP/demo" --commit "$commit" || true "${secret_files[@]}"'), /renders without the test keys/],
    ['render keys after ;', (t) => t.replace(SAMPLE_TAIL, ' --out "$RUNNER_TEMP/demo" --commit "$commit"; echo "${secret_files[@]}"'), /renders without the test keys/],
    ['render keys after |', (t) => t.replace(SAMPLE_TAIL, ' --out "$RUNNER_TEMP/demo" --commit "$commit" | tee "${secret_files[@]}"'), /renders without the test keys/],
    ['split render keys after || on a continuation line', (t) => split(t).replace(' \\\n            "${secret_files[@]}"\n', ' \\\n            || true "${secret_files[@]}"\n'), /renders without the test keys/],
  ];
  for (const [name, mutate, expected] of splitMutants) {
    it(`demo.yml: ${name}`, () => {
      const mutated = mutate(DEMO);
      assert.notEqual(mutated, DEMO, 'the mutant changed nothing');
      assert.ok(demoProblems(mutated).some((p) => expected.test(p)), JSON.stringify(demoProblems(mutated)));
    });
  }

  it('demo.yml: a Dependabot bump of every action to another major tag passes', () => {
    const bumped = DEMO.replaceAll('@v7', '@v12');
    assert.equal(bumped.split('@v12').length - 1, 4, 'checkout, setup-node and both uploads were bumped');
    assert.notEqual(bumped, DEMO);
    assert.deepEqual(demoProblems(bumped), []);
  });

  it('demo.yml and ci.yml: a comment or blank line after the approved command is not a finding', () => {
    const tail = (t, re) => t.replace(re, '$1          # the last command\n\n');
    const demo = tail(DEMO, /( {10}node scripts\/demo\/render\.mjs --milestone .*\n)/);
    const ci = tail(CI, /( {10}node scripts\/demo\/transcript\.mjs check-milestone .*\n)/);
    assert.notEqual(demo, DEMO);
    assert.notEqual(ci, CI);
    assert.deepEqual(demoProblems(demo), []);
    assert.deepEqual(ciProblems(ci), []);
  });

  // Passing fixtures for the exact scripts: a comment line, a trailing
  // comment, a blank line and a command split over continuation lines, in
  // each pinned step, change nothing bash runs, and are not findings.
  it('demo.yml and ci.yml: comments, blank lines and continuation lines in the pinned scripts pass', () => {
    const demo = inStepAll(DEMO, [
      ['Render the sample', `          ${COMMIT_READ}\n`, `          # The commit of the opening caption.\n          ${COMMIT_READ}\n\n`],
      ['Render the sample', 'sample.transcript.jsonl --out', 'sample.transcript.jsonl \\\n            --out'],
      ['Render the sample', ' "${secret_files[@]}"\n', ' "${secret_files[@]}"  # the test keys\n'],
      ['Render the milestones', '          shopt -s nullglob dotglob\n', '\n          # None is an empty list.\n          shopt -s nullglob dotglob\n'],
      ['Render the milestones', 'directories: ${#milestones[@]}"\n', 'directories: ${#milestones[@]}"  # 0 is fine\n'],
      ['Render the milestones', '--milestone "${milestones[@]}" --out', '--milestone "${milestones[@]}" \\\n            --out'],
    ]);
    const ciStep = (t) => /^ {6}- name: Check the milestones\n(?: {8}.*\n|\n)*/m.exec(t)[0];
    let ci = CI;
    for (const [from, to] of [
      ['          secret_files=()\n', '\n          # The keys, as arguments.\n          secret_files=()\n'],
      ['test-key files: ${#keys[@]}"\n', 'test-key files: ${#keys[@]}"  # both counts\n'],
      ['check-milestone "${secret_files[@]}" scripts', 'check-milestone \\\n            "${secret_files[@]}" \\\n            scripts'],
    ]) {
      const before = ciStep(ci);
      assert.notEqual(before.replace(from, to), before, from);
      ci = ci.replace(before, before.replace(from, to));
    }
    assert.notEqual(demo, DEMO);
    assert.deepEqual(demoProblems(demo), []);
    assert.deepEqual(ciProblems(ci), []);
  });

  // Not outside the subset: `&&`, `*`, `\"` and a continuation in a block
  // script, or an inline plain run with a quote and a backslash.
  it('demo.yml: escapes and globs in scripts are not YAML findings', () => {
    const t = inStep('Check the transcripts', '          node scripts/demo/transcript.mjs check', '          echo "a \\"*\\" &&" && ls tests/* \\\n            > /dev/null\n          node scripts/demo/transcript.mjs check')(DEMO).replace(
      '      - name: Install demo dependencies\n',
      '      - name: Say\n        run: echo "a\\"b" \\\n\n      - name: Install demo dependencies\n',
    );
    assert.notEqual(t, DEMO);
    assert.deepEqual(yamlSubsetProblems('demo.yml', t), []);
    assert.deepEqual(demoProblems(t), []);
  });

  it('demo.yml and ci.yml with CRLF line ends: one finding each', () => {
    assert.deepEqual(demoProblems(DEMO.replaceAll('\n', '\r\n')), ['demo.yml has a CR (U+000D) on line 1, which YAML reads as a line break and these checks do not: end lines with \\n alone']);
    assert.deepEqual(ciProblems(CI.replaceAll('\n', '\r\n')), ['ci.yml has a CR (U+000D) on line 1, which YAML reads as a line break and these checks do not: end lines with \\n alone']);
  });

  it('scriptLines reads a script as bash does: comments, continuations, quotes', () => {
    const texts = (s) => scriptLines(s).map((c) => c.text);
    assert.deepEqual(scriptLines('a \\\n  b # c\n\n# d \\\ne'), [
      { line: 1, text: 'a b' },
      { line: 5, text: 'e' },
    ]);
    // Glued by a continuation with no blank; a comment line ends a continued command.
    assert.deepEqual(texts('a\\\nb'), ['ab']);
    assert.deepEqual(texts('a \\\n#b\nc'), ['a', 'c']);
    // Not a comment: inside a word, after a continuation that glues, inside quotes, in ${#x}.
    assert.deepEqual(texts('echo "x"\\\n#; exit 0'), ['echo "x"#; exit 0']);
    assert.deepEqual(texts('a#b "c #d" \'e #f\' ${#g[@]}'), ['a#b "c #d" \'e #f\' ${#g[@]}']);
    // A comment after an operator; an escaped blank is no continuation; an escaped backslash neither.
    assert.deepEqual(texts('a;#b'), ['a;']);
    assert.deepEqual(texts('a \\ \nb'), ['a \\ ', 'b']);
    assert.deepEqual(texts('a \\\\\nb'), ['a \\\\', 'b']);
    // Quotes: blanks kept inside, a backslash-newline kept in single quotes, removed in double quotes.
    assert.deepEqual(texts('echo  "a   b"\t c'), ['echo "a   b" c']);
    assert.deepEqual(texts("'a\\\nb'"), ["'a\\\nb'"]);
    assert.deepEqual(texts('"a\\\nb"'), ['"ab"']);
    // `)` is no comment boundary: `$(a)#b` is one word (a subshell's `(a)#b`
    // is a comment to bash; kept here, it can only make a finding).
    assert.deepEqual(texts('x=$(a)#b'), ['x=$(a)#b']);
    assert.deepEqual(texts('a=(x)#b c'), ['a=(x)#b c']);
    // `(`, `|`, `&`, `<` and `>` are: `$(#b` starts a comment.
    assert.deepEqual(texts('a|#b\nc&#d\ne(#f'), ['a|', 'c&', 'e(']);
    // An escaped quote inside double quotes does not close them.
    assert.deepEqual(texts('echo "a\\" #b" c'), ['echo "a\\" #b" c']);
    // unindent removes the block's indentation, which decides a comment.
    assert.equal(unindent('    a\\\n    #b\n\n      c\n'), 'a\\\n#b\n\n  c\n');
  });

  it('each approved line reads as itself, so the approved scripts are compared word for word', () => {
    for (const script of [CHECK_MILESTONE_SCRIPT, RENDER_SAMPLE_SCRIPT, RENDER_MILESTONES_SCRIPT]) {
      for (const l of script) assert.deepEqual(scriptLines(l), [{ line: 1, text: l.trim() }], l);
    }
    assert.equal(CHECK_MILESTONE_SCRIPT.at(-1), CHECK_MILESTONE);
    assert.equal(RENDER_SAMPLE_SCRIPT.at(-1), RENDER_SAMPLE);
    assert.equal(RENDER_MILESTONES_SCRIPT.at(-1), RENDER_MILESTONES);
  });

  it('commands joins shell continuation lines into one command', () => {
    assert.deepEqual(commands(['  run: a \\', '    b \\  ', '    c', 'd', 'e \\']), ['  run: a b c', 'd', 'e']);
  });

  it('a trailing comment after the keys, or a command after the approved one, is not a finding', () => {
    const commented = DEMO.replace(SAMPLE_TAIL, `${SAMPLE_TAIL}  # the test keys`).replace(
      'check "${secret_files[@]}" scripts/demo/sample/sample.transcript.jsonl',
      'check "${secret_files[@]}" scripts/demo/sample/sample.transcript.jsonl && echo checked',
    );
    assert.notEqual(commented, DEMO);
    assert.deepEqual(demoProblems(commented), []);
  });

  it('simpleCommands strips a trailing comment and splits on ;, &&, ||, | and &', () => {
    assert.deepEqual(simpleCommands('  a "${#k[@]}" b && c || d; e | f & g # h && i'), ['  a "${#k[@]}" b', 'c', 'd', 'e', 'f', 'g']);
    assert.deepEqual(simpleCommands('a 2>&1 b >&2 c'), ['a 2>&1 b >&2 c']);
  });

  it('runScript reads an inline run, a literal block and a folded block', () => {
    assert.equal(runScript('      - name: x\n        run: echo a\n'), ' echo a');
    assert.equal(runScript('      - name: x\n        run: |\n          a\n\n          b\n        env:\n          X: y\n'), '          a\n\n          b\n');
    assert.equal(runScript('      - name: x\n        run: >-\n          a\n          b\n'), '          a\n          b\n');
    assert.equal(runScript('      - name: x\n        uses: y\n'), '');
  });

  it('onlyUses allows the listed forms of a variable and nothing else', () => {
    assert.ok(onlyUses('m=(a/*/)\nf "${m[@]}" ${#m[@]}', 'm', ['m=(a/*/)', '"${m[@]}"', '${#m[@]}']));
    for (const extra of ['m+=(b)', 'mapfile -t m < x', 'read -a m', 'f ${m[@]:1}', 'unset m', 'declare -a m=(b)']) {
      assert.ok(!onlyUses(`m=(a/*/)\n${extra}\nf "\${m[@]}"`, 'm', ['m=(a/*/)', '"${m[@]}"']), extra);
    }
    assert.ok(onlyUses('mx=1 xm=2 m_1=3', 'm', []));
  });

  it('a commented-out pull_request_target or secret is not a finding', () => {
    assert.deepEqual(demoProblems(`${DEMO}# pull_request_target: ${'${{ secrets.X }}'}\n`), []);
  });
});
