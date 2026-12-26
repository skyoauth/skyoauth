# Demo walk-through player and renderer

The player, the transcript checker and the render script of
[the demo walk-through proposal](../../docs/proposals/demo-walkthroughs.md)
(§2 "The mechanism", §5, §6). Eight journeys exist, M1a-1, M1a-2, M1a-3, M1a-4,
M1a-5, M1a-6, M1a-8 and M1a-9, with their golden transcripts in `tests/demo/golden/m1a/`
([Journeys and golden transcripts](#journeys-and-golden-transcripts),
below); the other
transcripts here are invented samples, `sample/sample.transcript.jsonl`
and the sample milestone `sample/m1a/` (two short journeys). A
walk-through is not evidence; only the conformance scenarios gate a
release.

## Run

Node 24 (22 works), and for rendering Chromium for Playwright and ffmpeg
(with ffprobe and libx264).

```bash
cd scripts/demo
npm ci --ignore-scripts
npx playwright install --with-deps chromium   # rendering only
cd ../..

node scripts/demo/transcript.mjs check scripts/demo/sample/sample.transcript.jsonl
node scripts/demo/transcript.mjs check-milestone scripts/demo/sample/m1a
node scripts/demo/render.mjs scripts/demo/sample/sample.transcript.jsonl --out "$(mktemp -d)" [--commit <sha>]
node scripts/demo/render.mjs --milestone tests/demo/golden/<m>... --out <dir> [--commit <sha>]

node --test scripts/demo/transcript.test.mjs scripts/demo/milestone.test.mjs scripts/demo/timing.test.mjs scripts/demo/vtt.test.mjs scripts/demo/render.test.mjs scripts/demo/workflows.test.mjs
node --test scripts/demo/render.e2e.test.mjs   # needs Chromium and ffmpeg; fails without them
```

`render.mjs` reads the transcript once and uses that snapshot for
validation, playback, the captions, the copy and its checksum. It writes
`<name>.mp4` (H.264, yuv420p, 1280x720, 30 fps, no audio,
faststart), `<name>.vtt`, `<name>.chapters.vtt` when the transcript has a
chapter record (at its step 0, below) and a byte copy
`<name>.transcript.jsonl`, and adds their lines to `SHA256SUMS`. It never replaces a file: rendering the same
transcript again into the same `--out` fails (use a fresh directory, or
remove the old files and their `SHA256SUMS` lines). `<name>` is the file
name without `.jsonl` and `.transcript`, and must be plain (letters, digits,
`.`, `_` and `-`, not first `.` or `-`) and match no secret rule or value.
A milestone render (`--milestone`, below) writes per milestone. A missing
ffmpeg, ffprobe or browser is an error, never a skip.
Both commands take `--secret-env NAME` and `--secret-file PATH`
(repeatable): a record holding the value of that environment variable, or
any string under a `seed`, `private_key`, `secret` or `password` key of that
JSON file (a hex value also as upper-case hex, base64 and base64url; a
value holding PEM blocks also as each base64 body line of 8 characters or
more, each block's body lines joined, and its DER bytes as hex in either
case and as base64url), is refused. A PEM written into the JSON string
with literal `\n` line ends (escaped twice) is read the same way. CI
passes every `tests/conformance/fixtures/**/*.test-key.json`.
A message names such a value by the file and its key path
(`recovery.test-key.json keys[0].seed`); a key name that is not plain
`[A-Za-z0-9_]` is shown by its position in its object (`<key 2>`), never
as itself. That position counts in JavaScript property order (as
`Object.keys` lists the parsed object: integer-like keys such as `"1"`
first, in ascending order, then the others in file order), not file order.
No value is dropped: a key repeated in one object (which `JSON.parse` would
keep only once) and a label shared by two files of the same name keep every
value, the later ones labelled `#2`, `#3`, ...

## Journeys and golden transcripts

The journeys are Rust tests of the `pg` target of `skyoauth-scenarios`, in
`tests/demo/` (`demo::runner`, `demo::redaction` and one module per
journey, today `demo::m1a_1`, `demo::m1a_2`, `demo::m1a_3`, `demo::m1a_4`, `demo::m1a_5`,
`demo::m1a_6`, `demo::m1a_8` and `demo::m1a_9`; layout §1.2, "Demo
journeys"). Each drives
the service libraries on fresh test databases (M1a-1, M1a-2, M1a-4 and M1a-6
instead run the built `skyoauth-operator` against the service's local socket
and admin listener, and so need `SKYOAUTH_OPERATOR_BIN`, the absolute path of
the binary, and a role with `CREATEROLE`; M1a-6 also sends, from a test client
of that listener, two refused requests, each followed by the same request
succeeding, and M1a-5 also the service's deployment-local
transport on a private socket, with raw JSON lines, and
the `skyoauth-operator` library as the workstation) and writes a transcript
that passes the format and redaction checks (the rules of
`transcript.mjs`, mirrored in Rust and pinned to this file) before
anything is written. It always runs in the `scenarios-pg` job; it needs
`SKYOAUTH_IT_DATABASE_URL` like every `pg` test that uses a database, and
fails without it. `tests/demo/agreement.v1.json` holds boundary cases that
both this checker (`transcript.test.mjs`) and the Rust mirror run, with
the verdict each must give, secret values in their printed form
(`<U+0009>`) included. The mirror labels a test-key value as this checker
labels a `--secret-file` value, and hides a file name or key path that
holds a configured value the same way (`test-key file #N`, `property #N`,
`<secret N>`).

The mirror also refuses pieces of a registered value that this checker
does not look for (its own forms, in `Secrets::add` of
`tests/demo/redaction.rs`, for a journey's values and the committed test
keys; this checker is unchanged). For an even-length hex value of at most
256 digits (a recovery seed, an operator key's seed, a signature) it
registers every window of 32 hex digits, in either case, and every window
of 21 characters of the base64 and base64url of the value's bytes from
offset 0, 1 and 2, so that a signature printed as two labelled halves or
as four quarters on four lines, or a seed printed as two labelled halves,
is refused, whether a piece is cut from the whole value's encoding or
encoded alone (a piece of 16 bytes or more encoded alone shares its first
21 characters with the encoding from its offset modulo 3). For each such
value it also registers its bytes in decimal as Rust's `Debug` prints a
byte array (`[81, 81, ...]`), with and without the brackets, and, for a
value of 16 to 128 bytes, every run of 16 of its bytes without brackets
(half a seed printed as `{:?}` of its slice). A message names the value's
label, or `<secret N>` when the label holds a piece, never the piece. Not
cut into windows: a value that is not hex (a token, a password, a PEM key:
its windows would hold text that is no secret, a JWT's header, the ASN.1
header every key of one type shares, the public key an EC private key
holds and its certificate shows) and a longer hex value. A hex value that
embeds public data (the hex of a seed followed by its public key) is cut
all the same, so its public part is refused too, which is why a PEM key is
not cut; no journey registers such a value. The machine-specific values
(the database URL's parts, the directories, the host name) get no
fragment forms at all, neither windows nor decimal lists. Still not found,
by the mirror either: a piece shorter than a window (a quarter of a
32-byte seed is 16 hex digits, 11 base64 characters, 8 bytes in decimal;
fewer than 16 bytes encoded alone or in decimal); a 16-byte run in decimal
of a value of more than 128 bytes; a PEM value's DER bytes in decimal (its
decimal form is its text bytes); a hex value's text bytes in decimal (its
decimal form is the bytes it encodes, not its digits); a value split by
more than line breaks and fixed-size windows can catch; a value in another
encoding (decimal one byte per line as `{:#?}` prints it, octal, base32,
escaped bytes).

```bash
cargo nextest run --locked -p skyoauth-scenarios --test pg -E 'test(/^demo::/)'
```

- **The golden.** `demo::<journey>::the_transcript_matches_its_golden`
  compares the transcript byte for byte with
  `tests/demo/golden/<m>/<journey>.jsonl` and fails with a line diff (`-`
  the golden, `+` this run) on a mismatch, and on a missing golden. The
  golden is read and passes the same format and redaction checks first; a
  golden that fails them is reported by line or step and rule, never
  printed (a wrong step number is not repeated either: the message gives
  the step expected). `two_runs_give_byte_identical_transcripts` runs the journey
  twice, on two databases, checks both transcripts against both runs'
  secrets, and only then compares them.
- **A copy.** With `SKYOAUTH_DEMO_OUT=<dir>` (an existing directory; an
  empty value fails; a relative path is resolved from the test's current
  directory, the package directory `tests/`) the golden test also writes
  the transcript to `<dir>/<m>/<journey>.jsonl`, and still compares. The
  copy is written to a fresh staging file in that directory, created
  exclusively (`.<journey>.jsonl.<pid>.<n>.partial`, the first `<n>` no
  entry holds, so a link planted under such a name is never followed and
  two exports never share one), synchronized, then renamed into place;
  a step that fails removes it. A
  directory that, resolved, is, lies in or holds `tests/demo/golden`, or
  whose copy would resolve into it (a dangling symlink at the copy's file
  included: its target is resolved as far as it exists) or be a hard link
  of the golden, is refused before anything is written.
- **Regenerating a golden.** After an intended change, rerun the journey
  with `SKYOAUTH_DEMO_BLESS=1`: its golden test writes the golden instead
  of comparing (any other value fails, and so does `SKYOAUTH_DEMO_BLESS`
  where `CI` or `GITHUB_ACTIONS` is present, even empty). Review the change with `git diff tests/demo/golden`,
  then run `check-milestone` over the directory with every
  `--secret-file`, as CI does. A golden is always written by the runner,
  never by hand. `milestone.json`, the journey order, is committed by
  hand.
- **The word `skyoauth` is refused wherever the database URL holds it.**
  The CI jobs' `SKYOAUTH_IT_DATABASE_URL` is
  `postgres://ci_pg_user:ci_pg_secret_1@localhost:5432/ci_pg_db_1`: its
  user, password and database name are not a part of the project's names
  (each is at least 8 characters, so each stays checked), so a journey may
  name `skyoauth-operator`. The redaction (`Secrets::add_database_url` in
  `tests/demo/redaction.rs`) registers the URL's user, its percent-decoded
  password and its database name each alone, as machine-specific values,
  and `skyoauth` has 8 characters, exactly the minimum
  (`MIN_SECRET_LENGTH`). So with any URL whose user, password or database
  is `skyoauth` (the URL the root `README.md` used to show, and a role
  `skyo_nonsuper` with the password `skyoauth`), any record that contains
  the word fails the journey's tests: `skyoauth-operator status` in a
  `command` is refused as "the value of the database URL's user",
  "... password" or "... database". The Node checker does not see the URL,
  so `check-milestone` alone would not catch it. A journey run locally
  must use a URL with no such component, as CI does: the matcher registers
  each complete decoded user, password and database name (and host) as one
  value, and a component is refused when its whole decoded value, if 8 or
  more characters, occurs in a record: `skyoauth`, and the other
  components a transcript spells out, such as `skyoauth_operator` or
  `recovery`; a role `build_skyoauth` is not refused by this rule. The test
  databases' and templates' names (`skyoauth_scn_...`, `skyoauth_scn_tpl_...`
  in `tests/src/pg.rs`, also matched by prefix in
  `tests/harness/pg_runtime_role.rs`) need no change: each name is
  registered whole, and only a record that holds a whole name is refused
  through it. The three CI jobs' URLs, their `postgres` service
  containers and `pg_isready` health commands change together
  (`scripts/ci/publish-badges.test.mjs` requires the coverage job's and
  the `scenarios-pg` job's URLs to equal `service-nextest`'s).

## Transcript format

UTF-8 JSON lines, each exactly `{"step":N,"type":T,"text":S}` as
`JSON.stringify` writes it (that key order, no spaces), optionally with a
fourth key `"allow":"hex-across-lines"` (below), with a final line feed.
`type` is `caption` (the caption bar), `command` (typed at the prompt),
`output` or `note` (dim annotation lines, such as a captioned library call),
or `chapter` (a journey's title, below); only `output` and `note` may hold
`\n`. `step` counts from 0 with no gap.
Errors are `file:line:` messages that name the rule or the expected field,
type or JSON position, and never repeat the record's text, its values or
unknown key names (so a rejected secret is not printed into a CI log); exit
1 on errors, 2 on a usage error (an empty file list included).

Refused in each line of a record's text:

- unknown fields, types and allow markers;
- these characters, anywhere in the text: CR and the other C0 controls
  but LF, DEL and the C1 controls; every format character (Unicode
  category `Cf`: the bidirectional marks, embeddings, overrides and
  isolates, the soft hyphen, zero width space, non-joiner and joiner, word
  joiner, the invisible operators, U+FEFF, the tag characters U+E0001 and
  U+E0020 to U+E007F, and the rest); every `Default_Ignorable_Code_Point`
  (also the variation selectors, U+034F, the Hangul fillers U+115F, U+1160,
  U+3164 and U+FFA0, and unassigned ignorable code points); a lone
  surrogate (`Cs`, only reachable as a JSON escape such as `\ud800` with no
  partner); and by name the line and paragraph separators U+2028 and
  U+2029, U+2800 (Braille pattern blank), U+FFFC (object replacement) and
  U+1D159 (musical symbol null notehead). They show nothing, or make a
  line read differently from its bytes, and could split a secret so that
  no rule below sees it whole. They are refused, never stripped. A record
  holding any of them gets one message, `control or bidirectional
  character U+XXXX in "text"`, naming the first one by its whole code
  point (`U+E0001`, not two UTF-16 halves; `U+D800` for a lone
  surrogate). Accepted costs: an emoji with variation selector 16
  (U+FE0F), a zero width joiner sequence and a subdivision flag (tag
  characters) are refused, and so are ZWNJ, ZWJ, RLM and LRM in
  non-English text. Not found: a character a font draws with no ink
  (U+A948 under Unifont, say), because the class is defined by Unicode
  properties and the listed code points, not by rendering. The properties
  follow the Unicode version of Node's
  ICU;
- a line over 120 characters; a record over 16 KiB; a missing final line
  feed;
- timestamp-like values: a date with a time, an HTTP date, a time of day
  with seconds, a number of exactly 10 digits (seconds) or 13 (milliseconds)
  whose value is a Unix time from 2001-09-09 to 2286-11-20, whatever the
  number means (a counter or an ID of that size is refused too). A bare
  date is allowed.

Refused in a record's text, in that text with its line feeds removed (and
with them replaced by spaces, and unindented: each run of spaces after a
line feed removed with the line feed, so a value printed over indented
continuation lines, as the journeys print a reply, is joined whole; other
spaces are kept), in each pair of adjacent records of any type, and in each
run of three or more consecutive `output` and `note` records (texts
concatenated directly, joined with spaces, and each unindented then
concatenated directly; a record's own leading spaces are kept); these
joined forms are what the allow marker below and the Authorization rule
refer to:

- a PEM header (`-----BEGIN ...-----`);
- a JWT-shaped string (`eyJ...` with two more dot-separated segments);
- a Bearer credential. In an `Authorization` or `Proxy-Authorization` field
  (any case; a header, or a quoted JSON or YAML key, also JSON-escaped as
  in `{\"Authorization\": \"Bearer ...\"}`) the Bearer value must be
  exactly `<redacted>` in the record: anything else, `<redacted>x`, an
  empty value or `$TOKEN` included, is refused. The value ends at a blank
  (below), a line feed, a quote, a comma or a semicolon, or at an escape
  that decodes to a blank or a quote: `\n`, `\r`, `\t`, `\"` or `\'`,
  lower case only. Any other
  backslash is part of the value, so `<redacted>\\abc`, `<redacted>\/abc`,
  `<redacted>\b`, `<redacted>\f`, `<redacted>\u0041` and an upper-case
  `<redacted>\N` or `<redacted>\U1b2c3` are refused. When the value is
  quoted (`"Bearer ...`), an escape after it other than its closing quote
  continues the string and is refused. Only in a joined form, which may
  glue the next line or record to it, need the value merely start with
  `<redacted>`.
  Elsewhere, `Bearer` and a token68 value with a digit or one of `_~+/=`,
  or of 16 characters or more; prose (`Bearer tokens are...`) and
  `<redacted>` pass, and so does an auth-param whose name is `realm`,
  `scope`, `error`, `error_description`, `error_uri` or
  `resource_metadata` (any case: `WWW-Authenticate: Bearer
  realm="skyoauth"`, `Bearer error="invalid_token"`, also with JSON-escaped
  quotes, and with blanks between the name and its `=`:
  `Bearer error_description = "expired"`). Any other `name=` after
  `Bearer` is a padded token and refused
  (`Bearer dGhpc2lz...MTI=` in a JSON value, `Bearer a1b2c3d4=e5f6`).
  A blank, in both rules (after `Bearer`, around the field's `:` or `=`,
  where a field's value ends, and before an auth-param's `=`), is a
  space, a tab, or one of the visible Unicode spaces U+00A0 (no-break
  space), U+1680, U+2000 to
  U+200A, U+202F, U+205F and U+3000: `Bearer` and a no-break space before
  a token is refused like `Bearer` and a space, and `<redacted>`, a
  no-break space and more text passes like `<redacted>` and a space.
  Nothing else is a blank (not VT, FF, CR, U+2028, U+2029 or U+FEFF,
  which the character rule refuses anyway);
- a hex run of 96 digits or more (an Ed25519 signature is 128). A 64-digit
  run, a public key or a hash, passes: it cannot be told from a seed, so
  only the seeds given with `--secret-file` are refused at that size;
- a base64url run of 86 characters or more (an Ed25519 signature) holding
  an upper-case letter, a lower-case letter and a digit;
- `--secret-env` and `--secret-file` values.

`"allow":"hex-across-lines"` lifts only the hex rule, only from the joined
forms that hold the marked record (the unindented ones too), for output
such as two bare public keys on adjacent lines, indented or not. The hex
rule still applies to each line, every other rule still applies, and secret
values are refused with the marker too.
Within a run of `output` and `note` records that holds marked records, each
stretch of three or more unmarked records between them is checked as its
own joined form, so a signature split over them is still refused (shorter
stretches are already covered as pairs).

This is a check for known shapes and known values, not a proof that a
transcript holds no secret. Not found: a credential of another shape; a
64-digit key or seed that is not a fixture's; a value split by anything but
line breaks, the spaces that indent the line after one, and record
boundaries (other spaces, a record's own leading spaces, other characters,
a different encoding); a value split over three or more records unless
they are all `output` or `note`. Joining unindented lines can also refuse
text that holds no secret, and the allow marker does not lift these (the
Rust runner has no marker): two 43-character base64url keys on adjacent
indented lines (joined, they read as one 86-character run), and a
capitalised word at the end of a line followed by an indented 88-digit hex
value (the word and the digits make a base64url run). (The Rust mirror also finds pieces of 32
hex digits or 21 base64 characters of a registered hex value, and its bytes
or 16 of them in decimal, in a journey's transcript; see "Journeys and golden
transcripts".) A review still reads every golden
transcript.

## Timing and determinism

`timing.js` is the one timing model: the player, the WebVTT writer and the
renderer all use it. Every time is computed from a record's step index and
content only (a fixed typing speed per character, fixed pauses), never from
a clock. Two runs of a journey must give byte-identical transcripts: the
transcript (and the VTT made from it) is what is compared, never the mp4,
which is only as stable as the browser and the encoder.

The player holds a pure black screen for `LEAD_IN_MS` before its first frame
(t0). The recording usually starts earlier, with the page load, but its
first frame can come late, inside the lead-in, so it may hold less than
`LEAD_IN_MS` of black: there is no minimum lead-in. The renderer runs
ffmpeg's `blackdetect` on the raw recording once (any black frame counts; the
player's own frames are never black) and starts the mp4 at the end of its
one black interval: when the recording started before t0, time 0 of the mp4
is t0. A recording that started at or after t0 holds none of the lead-in.
The checks of the frames below fail a cut whose frame is not the player, or
whose black follows a visible player. Not detected: a black start-up frame
followed directly by the player, or a blank frame between the player and a
blackout (when frame 0 is not the player either). In the measurements below the VTT cues lined up to about one frame of
the 25 fps recording; that is what was measured, not a guarantee, and
nothing in the render checks it to that precision.

The cut is checked against a one-sided late bound from the page's own clock.
The estimate is t0 (in the page's epoch time) less `Date.now()` taken just
before `newPage()` is called. The recording cannot start before that call
(Playwright times its frames from a recorder created inside it), so t0 in
the recording is at most the estimate plus the time the t0 frame takes to
reach the recording and the 25 fps frame grid: the render fails when the
cut is later than the estimate plus `LEAD_IN_LATE_SLACK_MS`, two recording
frames (80 ms). There is no early-side check. How much earlier than the
estimate the cut comes depends on how long `newPage()` and the recording's
first frame take, and that is unbounded under load: with 8 renders at once,
`newPage()` returned 87 to 298 ms late and the video started from 177 ms
before to 383 ms after it returned, and a two-sided check (an estimate taken
after `newPage()`, 200 ms either side) rejected 7 correct cuts of 24. No
clock check is needed on that side: the cut is the first non-black frame
after the lead-in, and the player shows nothing but black from its load
until t0, so the cut cannot be early, unless the recording caught a black
start-up frame and none of the lead-in. The picture catches that case when
the frame at the cut is not the player: the renderer checks the frame at the
cut (the frame the mp4 starts from) and fails unless it shows the player, a light title bar (rows 0-35,
mean grey at least 150) over its dark grey terminal (rows 36-607, mean grey
from 10 to 100; a real recording measured about 210 and 26). A 25 fps
recording with one black frame and then a blank white page until the player
appears at 0.640 s has one black interval, 0-0.040 s, inside the late bound;
its frame at the 0.040 s cut is white, so the render fails with `does not
show the player: the frame at the cut has no dark terminal`; a blank dark
page fails on the title bar, and a light strip over black on the terminal's
minimum (`no terminal background`). A black start-up frame followed directly
by the player is not detected: its cut frame is the player.

Frames before the black are checked too. The player is never shown before
t0, so when the black interval starts after the recording's first frame,
neither frame 0 (the start-up page or black in a recording that caught the
lead-in) nor the frame one recording frame (40 ms) before the black may
show the player. If one does, the interval is a blackout after t0 in a
recording that caught none of the lead-in, its end is late, and the render
fails with `the player was visible at the start of the recording` or `the
player was visible before the black interval` (each `(a blackout, not the
lead-in)`): for example the player from 0 to 0.16 s and black to 0.24 s,
cut at 0.24 s, would show the second caption at 1.000 s for its 1.240 s
cue. A blank or black start-up page before the lead-in (white to 0.20 s,
black to 0.84 s) passes, and a lead-in from the first frame needs neither
check. Not detected: a blank frame between the player and a blackout when
frame 0 is not the player (white, the player, a white frame, then black).

Every render logs `lead-in cut X s, page-clock estimate Y
ms, delta D ms (late bound +80 ms)` (D is the cut less the estimate; it is
usually negative, by about the start-up time). A cut past the bound is never
used: the render fails with the estimate, the bound, the delta and the
black interval. What it catches was seen under load: a
recording whose frames froze for 4.4 s after t0 (black from 0.12 to 5.24 s,
while the page clock put t0 near 0.9 s), which used to fail later with "the
recording holds 20.5 s after t0" and now fails at the cut with the numbers.

More than one black interval fails the render as ambiguous, with every
interval, its delta, the estimate and the bound. The player's frames are
never black, so only one interval can be the lead-in; the others are a
start-up flash before it or frames that froze or went blank after t0, and
the two cannot be told apart. Taking the interval nearest the estimate went
wrong both ways: a recording whose player appeared at 0.640 s and then
blacked out briefly to 0.960 s, with the page clock at 905 ms, was cut at
0.960 s and showed the second caption 340 ms before its cue; and black
ending at 0.040 s and at 5.240 s with the same page clock was cut at 0.040 s
and left 5.1 s of black in the mp4. With 8 renders at once, 1 of 16
recordings showed the t0 frame and then 4.2 s of black (black from 0.28 to
1.48 s and again from 1.52 to 5.72 s); another 16 at the same load each
had one black interval and passed.

So a heavily loaded runner may fail renders, as ambiguous or past the late
bound. That is deliberate: a failed render is better than a misaligned
video. Rerun it on a quieter runner; `DEMO_KEEP_RAW` keeps the recording
for a look.

By the clock, a mis-cut is caught only once it is later than the start-up time plus 80 ms
(measured start-up 69-503 ms under 8 concurrent renders); a cut a frame or
two late is not caught by the bound. The quiet lead-in
below is what keeps the cut on its frame, and the e2e test checks the
captions against the cues.

During the lead-in the player repaints a 4px corner square in two shades
that `blackdetect` still counts as black, so the screencast keeps receiving
black frames (twice locally, before that repaint was added, a render failed
with "no black lead-in found"). The repaint stops `LEAD_IN_QUIET_MS` (300
ms) before t0. While it ran up to t0, the screencast, busy with a frame
every refresh, delivered the t0 frame 43 to 83 ms late (20 renders, against
t0 measured from when each caption and output step became visible), so the
cut was as late, every caption came that much early in the mp4, and 6 of 25
e2e runs found the caption bar changing more than 150 ms before a cue. With
the quiet end, the same measurement gave -17 to +15 ms (12 renders), and 35
of 35 runs passed.

Set `DEMO_KEEP_RAW=<dir>` to keep the raw recording of a failed
render, in `<dir>/<name>/` (`<dir>/<m>/` for a milestone); a copy that
fails is reported on stderr and never replaces the render's own error, and a render that failed before the browser wrote a
recording reports that nothing was kept. `demo.yml` sets it and, when a step fails, uploads the
recordings as `demo-raw-recordings-N` (3 days). `render.e2e.test.mjs` checks that frame 0 is the player
(title bar and terminal), runs the cut on clips generated with ffmpeg
(`lavfi`, no browser) including the black-frame-then-white and blackout
cases above,
and checks that the caption bar changes at each cue boundary and not
before: unchanged is a mean difference below 4 and changed one above 6,
disjoint ranges (a keyframe pulse measures 1.4-2.4, a caption change
8.9-11.8);
`vtt.test.mjs` runs the player's own script on a virtual clock and checks
that each caption appears exactly at its cue's start, and that each title
card (below) clears the terminal and the caption bar for exactly its step.

### Chapters, the title card and the opening lead-in

The player and the timing model know the `chapter` record of section 6.1
of the proposal, `{"step":N,"type":"chapter","text":"M1a-2: <title>"}`
(the checker knows it too: see "Chapters and milestone directories"
below):

- **Title card.** At a chapter's start the player clears the terminal and
  the caption bar and shows the title, centred, until the chapter's step
  ends. Its duration is the caption rule applied to the title (1200 ms plus
  40 ms a code point), at least 1200 ms (`TITLE_CARD_MIN_MS`) and at most
  3000 ms (`TITLE_CARD_MAX_MS`). After the card the terminal starts empty
  and the caption bar stays empty until the next caption record.
- **Captions track.** A chapter is not a caption and has no cue in
  `<name>.vtt`. A caption's cue ends at the next caption's start or the
  next chapter's start, whichever comes first (the last one at the end of
  the video), which is when the player replaces or empties the bar.
- **Chapters track** (`toChaptersVtt` in `vtt.mjs`, `timing.chapterCues`):
  one cue per chapter, ids `chapter-<n>` (1-based, stream order), texts
  escaped like captions, contiguous from 0 to the end of the video: chapter
  1 starts at 0, every later one at its chapter record's start, and each
  ends where the next starts. Without a chapter it is the `WEBVTT` header
  alone.
- **Opening lead-in.** A caption record with no `step`, allowed only as
  the first record, lasts `OPENING_MS` (3000 ms) whatever its text: every
  later time moves by `OPENING_MS` and no step changes (the typing speed
  still follows each record's own step). Its captions cue has the id
  `opening` and always ends at `OPENING_MS`, its own step's end: a step-0
  caption or chapter replaces or empties the bar at that instant, and
  before any other step 0 (output, a command or a note) the player
  empties the bar itself, so the commit is never shown past the lead-in.
  It is not `LEAD_IN_MS`, the black screen before t0 that the renderer
  cuts: the opening is inside the timeline, from t0. Any other record
  without a step is refused.

## Chapters and milestone directories

A `chapter` record, `{"step":0,"type":"chapter","text":"M1a-2: Recover the
operator"}`, is a journey's title: one line of at most 80 code points, a
journey id (`M1a-2`, matching `^M[1-5][ab]?-[1-9][0-9]*$`), a colon, a space
and a title, not ending in a backslash (ffmpeg 6.1.1 would join the next
line of the mp4's chapter metadata to it, below); no `allow` marker. Its text is transcript text: every rule
above and the `--secret-env` and `--secret-file` values apply to it. In a
single file (`check`) there is at most one, and only as the first record, at
step 0. The sample transcript holds none.

A milestone directory holds `milestone.json` and one transcript per
journey:

```text
<m>/milestone.json   {"milestone":"M1a","journeys":["M1a-1","M1a-2"]}
<m>/<journey>.jsonl  m1a-1.jsonl, m1a-2.jsonl, ...
```

`check-milestone <dir>...` (the same `--secret-env` and `--secret-file`
options) checks, for each directory:

1. the names: the directory is named the lower case of the milestone id, which matches `^M[1-5][ab]?$`; the
   manifest is at most 64 KiB (no more than 64 KiB and one byte is ever
   read, even from a file that grows while it is read) and has exactly the
   keys `milestone` and `journeys` (each once), a non-empty list of journey ids of that
   milestone (`M1a-...`), each once; each listed journey has its file,
   named `<lower-case journey id>.jsonl`; the directory holds nothing else.
   Every entry is checked with `lstat`: a symlink (the directory itself,
   the manifest or a journey file) or a nested directory is an error, and
   no symlink is followed. A file is read only after an `lstat` and must be
   the same file (device and inode) once open; where Node has `O_NOFOLLOW`
   (Linux, macOS) the open also refuses a link. Windows has no
   `O_NOFOLLOW` in Node: there the guarantee is only that the file read is
   the regular file that `lstat` saw at that path. A link put in its place
   between the `lstat` and the open that leads to that same file is
   followed without notice (what is read is still that file), and where a
   file system reports no usable inode the comparison proves less;
   none of this was run on Windows;
2. each journey file alone, with every rule, plus its chapter as the first
   record, at step 0, naming the file's journey;
3. the joined stream, the journeys in manifest order, each step renumbered
   to the records of the earlier journeys plus its step in its file. When
   every journey file is valid, that stream is serialized and checked in
   milestone mode with every rule, so a record that renumbering pushes
   over the 16 KiB cap is refused (`record longer than 16384 bytes (in the
   joined milestone stream, as step 13)`) and still keeps its step and its
   place in the windows, so it causes no follow-on error; each error is
   mapped back to its file and line. When a file has errors, only the pairs across each
   journey boundary (the last record of one journey and the next one's
   chapter) are checked, over every parsed record of every file, the ones
   with errors included;
4. the same records without the chapters, each keeping its file and line:
   the pair of the last record of one journey and the first record of the
   next, reported as `(chapters removed)`;
5. every chapter's text joined, in manifest order (directly and with a
   space), reported as `(titles joined)`.

A run of `output` and `note` records never spans a journey boundary (a
chapter ends it), so the passes 3 and 4 add only the pairs across it; every
other window is one file's, already checked alone. Not found: a value split
over three or more records across a boundary (the last record of one
journey, the next chapter and the next journey's first record; or two
records on one side and one on the other). The lead accepted that gap: the
title card clears the terminal, so the pieces are never on screen together.

A record refused for its fields (an unknown key, a missing `step` or
`type`) is never in the valid records, but when its `text` is a string it
keeps its place: its text is checked, and it stays its neighbours'
neighbour in every window. Its valid `step` still counts, so the next record
is not refused for a gap.

Errors are printed at a file and line, never at a joined line
(`m1a-2.jsonl:1: JWT-shaped string across the records on m1a-1.jsonl:14 -
m1a-2.jsonl:1 (texts joined)`); an error already reported for a file alone
is not repeated, and allow markers carry over. Names are never echoed as
given:

- a directory entry is printed only when it is `milestone.json` or a journey
  file name and matches no secret rule or `--secret-env`/`--secret-file`
  value; any other entry is `<entry N>` (its place in the sorted listing),
  and a listed journey's missing file that matches a secret value is
  `<listed file N>`;
- a journey id (in a manifest message, a missing file's message or a
  chapter's) is printed only when neither it nor its file name matches a
  secret rule or value (a 100-digit id is a hex run); else the message
  names its place, `journeys[2]`, or leaves the ids out;
- a printed path is the printed directory and the printed name joined as
  text, never normalized (a `..` is printed as given), and a whole path
  that matches a secret value is printed with the entry's place instead;
- a path argument (of `check` or `check-milestone`, and the transcript of
  `render.mjs`, in its validation errors and when it cannot be read) that
  matches a secret rule or value is `<argument N>`; `checkMilestone()` and
  `recordsFromBytes()` called directly name their path the same way by
  default (`argumentLabel`, shared with the CLI), `checkMilestone()` in its
  problems and in the note that the joined checks were skipped;
- a secret's label in a message (`the value of DEMO_PW`, `the value of
  recovery.test-key.json keys[0].seed`: a `--secret-env` name, or a
  `--secret-file` base name and JSON key path) that matches a secret rule or
  any configured value, its own included, is `<secret N>` instead, N its
  place among the configured secrets (the `--secret-env` ones first, then
  each `--secret-file` in order). Two `--secret-env` names that print the
  same (`A` followed by ESC, and `A<U+001B>`) keep both values, the later
  one labelled `A<U+001B> #2`;
- a usage error about the options never prints a value configured before
  it, and a `--secret-env` error none configured after it either
  (`transcript.mjs` and `render.mjs` alike, `configuredSecrets`): every
  `--secret-env` value is read, and every `--secret-file` loaded, before a
  `--secret-env` error is raised, so a `--secret-env` name that matches a
  secret rule or any configured value is `--secret-env #N`; a
  `--secret-file` error is raised as its file loads, and its path, or a key
  path in it, that matches a secret rule or a value configured before it
  (its own file's values read so far included) is `--secret-file #N` or
  `field #N` (N the place among the options of that kind, or among the
  file's secret fields); otherwise they are printed readable;
- every other name printed (paths, `--secret-file` paths and labels,
  `--secret-env` names) has the characters the transcript text refuses
  (the class above) and line feeds escaped, each as its whole code point:
  `<U+001B>`, `<U+200B>`, `<U+E0001>`, and `<U+D800>` for a lone surrogate
  in a name passed through the API (a command-line argument cannot hold
  one: bytes that are not UTF-8 arrive as U+FFFD, which is visible and
  printed as is). So a name cannot move the cursor, rewrite a line, fake
  another message or hide a character. `render.mjs` does the same for the
  transcript path, the `--out` paths (its own messages, the files it
  lists, a failed tool's command line and stderr tail), the
  `DEMO_KEEP_RAW` destination and an unexpected argument.

A manifest, a journey line or a `--secret-file` too deeply nested to read
is reported as such (the last one as a usage error).

Four kinds of message are capped at 20 each, then one `... and N more`
line:

- bad entries of `journeys`;
- listed journeys with no file;
- listed journey files that are not regular files (a symlink, a directory,
  anything else) or cannot be read (with `lstat`, or opened or read after
  `lstat` saw a regular file);
- every other bad directory entry, in one shared count: an entry that
  cannot be `lstat`-ed, a symlink, a nested directory, any other
  non-regular file, a regular file that is not listed (or, without a
  manifest, is not `milestone.json` or a journey file name), and an
  unlisted `.jsonl` file that `lstat` saw as a regular file but that then
  cannot be read (so such a file takes two places: not listed, and not
  readable). Its count line names unlisted entries when only they were left
  out, else all of these kinds.

`milestone.json`'s own entry message (a symlink, not a regular file) is
never capped, and the listed journey files have their own cap, so both are
named however many other entries are bad. The count lines come after the
journey files are read, so the files that could not be read are counted.

Not capped: the checks of each file alone. Every regular `.jsonl` file of
the directory is read and checked alone: the listed ones, and also every
unlisted one (and, with a bad or missing manifest, every one), even when
its "not listed" message was left out by the cap; each such file's errors
are all reported, at its file and line. The manifest's other problems and
the errors of the joined passes are not capped either. With a bad manifest
the joined checks are skipped (said on stderr), and the command goes on to
the next directory. Exit 1 when anything failed, 2 on a usage error, including no
directory at all, so a glob that matched nothing fails.

Not limited: the total size of a milestone. Each journey file is checked
alone first, but the joined pass serializes every journey of the milestone
into one string before it validates it, so a very large milestone can
exceed the longest string the runtime allows, or its memory, and abort the
run (an uncaught error, not a reported problem), and the directories after
it are then not checked. That is a failed run, not a leak (nothing is printed from the
records). Incremental validation or a per-milestone cap is a follow-up
(section 6.3 of the proposal).

The directory is looked up as given: only trailing `/` and `/.` are
removed (so `m1a/` and `m1a/.` still see a symlinked `m1a`), and a `..` is
left to the file system, which resolves it after any link before it, as
`ls` would. Its own name is the last segment, or for `.` and `..` the last
segment of its real path as the OS resolves it (`realpath(3)`, so
`a/link/..` is the parent of the link's target, not `a`;
`check-milestone .` works inside it). Only the
directory itself and its entries are checked for links, not the
directories above it, and only once: a directory replaced by a link after
that check is not noticed (an accepted limit, section 6.3 of the proposal).

The tests assume POSIX paths (`/` separators) and symlinks; they run on
Linux only.

`validateTranscript(bytes, { milestone: true })` is the milestone mode for
a joined stream: it opens with a chapter at step 0 and allows a chapter at
a later step; `check` never uses it.

## Rendering a milestone

`render.mjs --milestone <dir>... --out <dir> [--commit <sha>]` renders each
milestone directory (built in chapters PR 3, section 6.11 of
[the proposal](../../docs/proposals/demo-walkthroughs.md#6-chapters-and-one-video-per-milestone)).
`demo.yml` runs it over every `tests/demo/golden/*/` directory (today
`m1a`; [CI](#ci) below); the sample milestone is rendered only by
`render.e2e.test.mjs`, into its own temporary directory, never into a
published one (its id is `M1a`, but it is invented).

- **The check.** Each directory is checked by `checkMilestone` with every
  rule, the same `--secret-env` and `--secret-file` values, and the same
  names in its messages (`argumentLabel`: `<argument N>` for a path that
  matches a secret rule or value), before any tool runs. A failed check is
  reported with `check-milestone`'s messages. That one read is what is
  played and published: the joined stream it validated and the manifest
  bytes it parsed.
- **The outputs**, named from the lower case of the validated milestone id
  `<m>`, never from a path: `<m>.mp4` (with one chapter per journey),
  `<m>.vtt` (captions), `<m>.chapters.vtt` (chapters), `<m>.transcript.jsonl`
  (the joined stream exactly, steps renumbered, no opening record) and
  `<m>.milestone.json` (a byte copy of the manifest), and their lines in
  `SHA256SUMS`. A single transcript writes no manifest; one with a chapter
  record at its step 0 has that one chapter in its mp4 and writes
  `<name>.chapters.vtt` too (a stream with a chapter always has a chapters
  VTT), one with no chapter writes none.
- **The opening caption.** `--commit` takes 7 to 12 lower-case hex digits
  (anything else is a usage error, exit 2, and the value is not printed).
  The video then opens with `<milestone id> at commit <sha>` for
  `OPENING_MS` (3000 ms) before step 0, or, for a single transcript, the
  fixed `Demo walk-through at commit <sha>` (never a path). It shifts no
  step, has the `opening` captions cue and is in no published transcript:
  it is generated at render time. It is checked as played, with every rule
  and the secret values: alone (a 10-digit all-numeric commit is a Unix
  time and is refused) and in a pair window with the stream's first record,
  as a two-record transcript (the first record as a note at step 1, its
  allow marker kept), so a value split over the commit and step 0 is
  refused (`the opening caption (--commit): hex run of 96 or more digits
  (signature-sized) across the records on the opening caption - step 0
  (texts joined)`).
- **The mp4 chapters.** An ffmpeg `FFMETADATA1` file of one `[CHAPTER]` per
  chapter cue (`TIMEBASE=1/1000`, `START`, `END`, `title`, with `\`, `=`, `;`
  and `#` escaped by a backslash, and no global tag) is a second input,
  with `-map_metadata 1 -map_metadata:s -1 -map_chapters 1` in place of
  `-map_metadata -1` (`:s -1` drops the recording's stream metadata, such
  as a stream title or handler name, which `-map_metadata 1` alone let
  through to the mp4's track). The cut is an output `-ss`, and ffmpeg moves
  the chapters it copies by the output's start: without a correction every
  chapter came out early by the cut (0.840 s on a test clip). The metadata
  input therefore carries `-itsoffset <cut>`, and the chapters keep the
  timeline's times. The mp4 has one video stream and one data stream (the
  chapter text track), no audio, the container's brand tags and the
  muxer's own stream tags only. Two encodes with the bitexact flags were
  byte-identical, and the frame at the cut is unchanged by the second input.
  **Only ffmpeg 6.1.1 is verified** (Ubuntu 24.04's `6.1.1-3ubuntu5`,
  locally and on the CI runner, where `demo.yml` installs it with apt):
  another version may shift chapters or read the metadata file differently,
  and the per-render chapter check turns such a difference into a failed
  render. That check: after the encode, ffprobe's chapters must equal
  `timing.chapterCues` of the played stream (as many, each start and end to
  the millisecond, each title), or the render fails and publishes nothing
  (the e2e test also compares them with the chapters VTT, titles holding
  each of `\ = ; #`). A title cannot end in a backslash: ffmpeg 6.1.1's
  metadata reader joins the next line to a line that ends in one, even an
  escaped one, and the render exited 0 with the first title lost; the
  checker refuses such a chapter and `escapeFfmetadata` refuses it too.
- **Staged publication.** For each render: a pre-check of its output names
  only (none may exist in `--out`, a dangling link included) and of
  `SHA256SUMS`, which must parse strictly (`<64 lower-case hex>  <name>`
  lines, a plain name, sorted by name, none twice, a final line feed; at
  most 1 MiB; a link or a directory is refused) and list none of them; other
  files are not looked at. The render goes into a fresh `.staging-XXXXXX`
  directory inside `--out`; each file is then linked in (never replacing
  one: a name that appeared since the pre-check fails) and its staged copy
  unlinked, and `SHA256SUMS`, read again strictly, is rewritten as its old
  lines plus the new ones, sorted, through a temporary file in the staging
  directory and a rename. On any failure the files already linked in are
  removed, `SHA256SUMS` is left as it was and the staging directory is
  deleted, so a failed render leaves nothing that could make a later
  pre-check fail. `SHA256SUMS` has one writer at a time: two renders into
  one `--out` at once are not supported (the later rename would drop the
  other's lines).
- **Signals are not handled.** A render killed by a signal (Ctrl-C, a
  cancelled CI job) leaves its `<out>/.staging-XXXXXX` directory and its raw
  recording directory (`$TMPDIR/skyoauth-demo-raw-XXXXXX`) behind, and, if
  it was killed while publishing, the files already linked in without their
  `SHA256SUMS` lines (remove them before rendering again). Nor are the
  child processes stopped: a signal during the encode leaves ffmpeg
  running to the end of the encode, writing into the staging directory
  (checked: 3.7 s on after a SIGTERM, 5.9 s after a SIGKILL); a kill during
  the playback can leave Chromium and the Playwright recorder running:
  an earlier review run on `main` saw about 15–20 s; two later checks
  did not reproduce it (≤0.2 s after SIGINT or SIGTERM, ≤2 s after
  SIGKILL); how long they outlive a kill is not bounded here. A leftover
  staging directory is ignored: the pre-check looks only at the render's
  own output names and `SHA256SUMS`, and `demo.yml`'s upload globs
  (`*.mp4`, `*.vtt`, `*.transcript.jsonl`, `*.milestone.json`,
  `SHA256SUMS` directly in the output directory) do not reach into it.
- **Failures.** With several directories every one is rendered, a failed
  one does not stop the next, and the run ends with exit 1 and
  `render: N of M milestone(s) failed: <dir>, ...`.
- **Deadlines.** The playback's `page.evaluate` is raced against the
  timeline's length plus 60 s (`PLAYBACK_SLACK_MS`); at the deadline the
  render fails with `the playback did not finish within ...` and the browser
  is closed. Every ffmpeg and ffprobe call is killed with SIGKILL after
  `TOOL_TIMEOUT_MS` (120 s), or for a call on the recording (the duration
  probe, blackdetect, the frame checks, the encode) 120 s plus four times
  the timeline's length.

## CI

- **`ci.yml`, job `demo-transcripts`** (in `CI passed`, on every change):
  the pure self-tests, `check` over every `.jsonl` under `tests/demo` and
  the sample transcript, and the step "Check the milestones":

  ```bash
  shopt -s nullglob dotglob
  milestones=(tests/demo/golden/*/)
  node scripts/demo/transcript.mjs check-milestone "${secret_files[@]}" scripts/demo/sample/m1a "${milestones[@]}"
  ```

  with `--secret-file` for every committed `*.test-key.json` (none fails the
  step). The sample milestone is always passed, so the list is never empty;
  with no golden directory the glob passes nothing (`nullglob`), and a
  hidden directory is passed (`dotglob`) and refused for its name. A
  `.jsonl` under `tests/demo/golden/` that is not inside a directory there
  fails the step (counted, not named; `find tests/demo/golden -name
  '*.jsonl' ! -path 'tests/demo/golden/*/*'` lists them).
- **`demo.yml`** (not in `CI passed`): the checkout is
  `github.event.pull_request.head.sha` on a `pull_request` run (not the
  merge commit) and `github.sha` otherwise, with `persist-credentials:
  false` and a read-only token. The step "Name the rendered commit" takes
  the same value through `env:`, checks that it is the commit checked out,
  and keeps its first 12 characters, validated as `^[0-9a-f]{7,12}$`, for
  `--commit`. After the e2e test, and whether or not it passed (`if: ${{
  !cancelled() }}`): "Render the sample" (the sample transcript, with
  `--commit`), "Render the milestones" (`render.mjs --milestone` over
  `tests/demo/golden/*/` only, never `scripts/demo/sample/`; nothing to do
  with no golden directory) and the `sha256sum --strict -c` check; then,
  only when that check passed (`if: ${{ !cancelled() &&
  steps.verify.outcome == 'success' }}`), the upload of `*.mp4`, `*.vtt`
  (the chapters VTT included), `*.transcript.jsonl`, `*.milestone.json`
  and `SHA256SUMS` as `demo-videos-N`. A run that is red because one
  milestone failed still uploads the others, so whatever publishes them
  (the release job, section 5 of the proposal) takes them only from a
  successful run. `workflows.test.mjs` pins all of this, with a mutant
  for each rule (section 6.7 of the proposal lists the pins).
- **The timeout.** The render job's `timeout-minutes` is 15 (setup, the
  e2e test and the sample transcript's render) plus, for each golden
  milestone, twice its video length in minutes plus 2, rounded up; with no
  golden milestone it is 15; with `m1a` (M1a-1, M1a-2, M1a-3, M1a-4, M1a-5,
  M1a-6, M1a-8 and M1a-9) it is 67.
  `workflows.test.mjs` computes the value from the committed golden
  directories (`expectedTimeoutMinutes`: the length of the stream as
  played with `--commit`) and fails until the workflow has it.
- **A milestone PR** adds `tests/demo/golden/<m>/` (`milestone.json` and
  one golden file per journey, above) and sets `demo.yml`'s
  `timeout-minutes` to the value the failing `workflows.test.mjs` names
  (the sample milestone, 28 s, would add 3). Nothing else in the workflows
  changes: both globs pick the new directory up.

## Never committed

The mp4 files and `out/` (in `.gitignore`). The videos are run artifacts of
`.github/workflows/demo.yml`, which is not part of `CI passed`; it checks
and renders against the values of every committed `*.test-key.json`
(`--secret-file`, failing when there is none), as the `demo-transcripts`
job of `ci.yml` does for the committed transcripts on every change. Those
values are the recovery seeds and, of the TLS keys, each key's whole PEM
text, each base64 body line of 8 or more characters, the joined body and
the DER bytes as hex in either case and as base64url, and the encrypted
key's password.
