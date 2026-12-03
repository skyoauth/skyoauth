//! The demo journey runner (docs/proposals/demo-walkthroughs.md §2, part 1
//! "A journey runner", and §6): a helper module of the `pg` target, not a
//! scenario (no name matching `a\d\d_`, no stage lists its tests).
//!
//! A journey is a script of steps, each a captioned library call (M1a has
//! no served command yet) with what it shows. It drives the service
//! libraries against a private PostgreSQL database of the harness
//! ([`skyoauth_scenarios::pg::TestDb`]), takes every generated ID from the
//! deterministic `ids::test_support::SequentialIds` and every time from a
//! fixed clock, and writes a [`Transcript`]: the typed JSON lines that
//! `scripts/demo/transcript.mjs` validates, the journey's `chapter` record
//! at step 0 (§6.1), then `caption`, `command`, `output` and `note`
//! records with a step index that counts from 0 with no gap. There is no
//! wall-clock time in it.
//!
//! # What a transcript may hold
//!
//! Only text the project formats itself (§2, "Determinism and its
//! hazards"): string fields of the registry rows, the stored text of an
//! enumeration (`as_str`), constraint names, and integers written by
//! [`decimal`]. Never the `Debug` or `Display` of a std or third-party type
//! (CI installs the unpinned `stable` toolchain), never a `created_at`-style
//! column. Every record is printable ASCII, a line feed allowed only in
//! `output` and `note`, each line at most [`MAX_COLUMNS`] characters: the
//! emitter refuses anything else (it panics), so the checker's character
//! class (controls, format characters, default ignorables) can never be
//! reached. The serialization is exactly the checker's canonical one,
//! `{"step":N,"type":T,"text":S}` and a line feed, with `"`, `\` and the
//! line feed escaped as `JSON.stringify` escapes them.
//!
//! # The gate every journey passes ([`finish`])
//!
//! 1. [`check_format`]: the bytes parse back into the same records, in the
//!    canonical form, steps `0..n`, the chapter at step 0 only, naming the
//!    journey.
//! 2. The redaction check ([`super::redaction::check`]): no secret shape
//!    of the checker's rules and no value of a secret-holding variable,
//!    and no machine-specific value. It runs before anything is written or
//!    printed, so neither a file nor a diff can carry a leak.
//! 3. When `SKYOAUTH_DEMO_OUT` ([`OUT_VAR`]) is set, the transcript is
//!    written to `<dir>/<m>/<journey>.jsonl` (`<m>` the lower-case
//!    milestone, as under `tests/demo/golden/`); the directory must exist.
//!    An empty value is an error, not "unset".
//! 4. With `SKYOAUTH_DEMO_BLESS=1` ([`BLESS_VAR`]) the transcript is
//!    written as the golden, `tests/demo/golden/<m>/<journey>.jsonl`, in
//!    place of the comparison; the blessed file is then reviewed with
//!    `git diff`. Any other value, or the variable set where `CI` is set,
//!    fails the test. Otherwise the transcript is compared byte for byte
//!    with the committed golden, and a mismatch (or a missing golden)
//!    fails the test with a line diff. There is no skip: unset variables
//!    mean "compare", and the journey always runs (layout §1.2, "never
//!    pass vacuously").
//!
//! nextest runs each test in its own process, in parallel: each journey
//! writes only its own file, and only its golden test writes (the two-run
//! test writes nothing), so no two tests share a file (§2).

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use super::redaction::{self, Secrets};

/// Names a directory the transcripts are also written to.
pub(super) const OUT_VAR: &str = "SKYOAUTH_DEMO_OUT";
/// `1` writes the golden instead of comparing with it.
pub(super) const BLESS_VAR: &str = "SKYOAUTH_DEMO_BLESS";
/// Characters per displayed line (the checker's `MAX_COLUMNS`).
pub(super) const MAX_COLUMNS: usize = 120;
/// Characters of a chapter's text (the checker's `MAX_CHAPTER_CHARS`).
pub(super) const MAX_CHAPTER_CHARS: usize = 80;

/// A record type of the transcript format (the checker's `TYPES`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Chapter,
    Caption,
    Command,
    Output,
    Note,
}

impl Kind {
    const ALL: [Self; 5] = [
        Self::Chapter,
        Self::Caption,
        Self::Command,
        Self::Output,
        Self::Note,
    ];

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Chapter => "chapter",
            Self::Caption => "caption",
            Self::Command => "command",
            Self::Output => "output",
            Self::Note => "note",
        }
    }

    /// Whether the text may hold a line feed (the checker's
    /// `MULTILINE_TYPES`).
    pub(super) fn multiline(self) -> bool {
        matches!(self, Self::Output | Self::Note)
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == text)
    }
}

/// One journey of the proposal's section 1, by its ids (§6.2).
pub(super) struct Journey {
    /// The milestone id, `^M[1-5][ab]?$`, for example `M1a`.
    pub(super) milestone: &'static str,
    /// The journey id, `<milestone>-<n>`, for example `M1a-9`.
    pub(super) id: &'static str,
    /// The chapter title, after `<id>: `.
    pub(super) title: &'static str,
}

impl Journey {
    /// The chapter record's text, `<id>: <title>`.
    pub(super) fn chapter(&self) -> String {
        format!("{}: {}", self.id, self.title)
    }

    /// The golden directory's name: the lower-case milestone id.
    pub(super) fn milestone_dir(&self) -> String {
        self.milestone.to_ascii_lowercase()
    }

    /// The transcript's file name, `<lower-case journey id>.jsonl`.
    pub(super) fn file_name(&self) -> String {
        format!("{}.jsonl", self.id.to_ascii_lowercase())
    }

    /// The committed golden, relative to the repository root.
    pub(super) fn golden_display(&self) -> String {
        format!(
            "tests/demo/golden/{}/{}",
            self.milestone_dir(),
            self.file_name()
        )
    }

    fn golden_path(&self) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("demo")
            .join("golden")
            .join(self.milestone_dir())
            .join(self.file_name())
    }
}

/// One record.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Record {
    pub(super) step: u64,
    pub(super) kind: Kind,
    pub(super) text: String,
}

/// A journey's transcript, built step by step. Each method appends one
/// record at the next step; [`Transcript::new`] writes the chapter.
pub(super) struct Transcript {
    journey: &'static Journey,
    records: Vec<Record>,
}

impl Transcript {
    /// A transcript holding the journey's chapter record at step 0.
    pub(super) fn new(journey: &'static Journey) -> Self {
        let mut transcript = Self {
            journey,
            records: Vec::new(),
        };
        transcript.push(Kind::Chapter, journey.chapter());
        transcript
    }

    pub(super) fn caption(&mut self, text: impl Into<String>) {
        self.push(Kind::Caption, text.into());
    }

    pub(super) fn command(&mut self, text: impl Into<String>) {
        self.push(Kind::Command, text.into());
    }

    /// `lines` joined with line feeds.
    pub(super) fn output<S: AsRef<str>>(&mut self, lines: &[S]) {
        self.push(Kind::Output, join_lines(lines));
    }

    pub(super) fn note(&mut self, text: impl Into<String>) {
        self.push(Kind::Note, text.into());
    }

    pub(super) fn journey(&self) -> &'static Journey {
        self.journey
    }

    pub(super) fn records(&self) -> &[Record] {
        &self.records
    }

    /// The canonical JSON lines.
    pub(super) fn to_jsonl(&self) -> String {
        serialize(&self.records)
    }

    /// Appends a record at the next step, refusing text the format or this
    /// runner does not allow (see the module docs).
    fn push(&mut self, kind: Kind, text: String) {
        let step = u64::try_from(self.records.len()).unwrap();
        if let Err(problem) = text_problem(kind, &text, step, self.journey) {
            panic!("the {} record at step {step}: {problem}", kind.as_str());
        }
        self.records.push(Record { step, kind, text });
    }
}

fn join_lines<S: AsRef<str>>(lines: &[S]) -> String {
    let mut text = String::new();
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            text.push('\n');
        }
        text.push_str(line.as_ref());
    }
    text
}

/// Why `text` may not be the text of a `kind` record at `step` of
/// `journey`, or `Ok`.
fn text_problem(kind: Kind, text: &str, step: u64, journey: &Journey) -> Result<(), String> {
    if text.is_empty() {
        return Err("empty text".into());
    }
    for (index, line) in text.split('\n').enumerate() {
        if index > 0 && !kind.multiline() {
            return Err("a line feed in a one-line record".into());
        }
        if line.is_empty() {
            return Err("an empty line".into());
        }
        if !line.bytes().all(|byte| (0x20..0x7f).contains(&byte)) {
            return Err("a character that is not printable ASCII".into());
        }
        if line.len() > MAX_COLUMNS {
            return Err(format!("a line over {MAX_COLUMNS} characters"));
        }
    }
    match (kind, step) {
        (Kind::Chapter, 0) => {
            if text != journey.chapter() {
                return Err("a chapter that does not name the journey".into());
            }
            if text.len() > MAX_CHAPTER_CHARS || text.ends_with('\\') {
                return Err(format!(
                    "a chapter over {MAX_CHAPTER_CHARS} characters or ending in a backslash"
                ));
            }
            Ok(())
        }
        (Kind::Chapter, _) => Err("a chapter after step 0".into()),
        (_, 0) => Err("step 0 is not the chapter".into()),
        _ => Ok(()),
    }
}

/// The canonical JSON lines of `records`.
pub(super) fn serialize(records: &[Record]) -> String {
    let mut out = String::new();
    for record in records {
        out.push_str(&line(record));
        out.push('\n');
    }
    out
}

/// One record as the checker's canonical line, without its line feed.
fn line(record: &Record) -> String {
    format!(
        "{{\"step\":{},\"type\":{},\"text\":{}}}",
        decimal(record.step),
        json_string(record.kind.as_str()),
        json_string(&record.text)
    )
}

/// `text` as a JSON string, as `JSON.stringify` writes it for the
/// printable ASCII and line feeds the emitter allows: `"`, `\` and the line
/// feed escaped, nothing else.
fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// `n` in decimal, written by the runner itself rather than by a std
/// `Display` (the module docs, "What a transcript may hold").
pub(super) fn decimal(n: u64) -> String {
    let mut digits = Vec::new();
    let mut rest = n;
    loop {
        digits.push(b'0' + u8::try_from(rest % 10).unwrap());
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    digits.reverse();
    String::from_utf8(digits).unwrap()
}

/// [`decimal`] of a signed value that is never negative here (a revision,
/// an audit sequence).
pub(super) fn count(n: i64) -> String {
    decimal(u64::try_from(n).expect("a count is never negative"))
}

/// Parses `bytes` back into records and checks the format: each line the
/// canonical serialization of `{"step":N,"type":T,"text":S}` (no other
/// key), steps `0..n` with no gap, the journey's chapter at step 0 and no
/// other chapter, every text as [`Transcript`] allows it, and a final line
/// feed. Every problem, as `line N: ...` (never the text).
pub(super) fn check_format(journey: &Journey, bytes: &str) -> Result<Vec<Record>, Vec<String>> {
    let mut problems = Vec::new();
    let mut records = Vec::new();
    if bytes.is_empty() {
        return Err(vec!["no record".into()]);
    }
    let Some(body) = bytes.strip_suffix('\n') else {
        return Err(vec!["no final line feed".into()]);
    };
    for (index, raw) in body.split('\n').enumerate() {
        let number = index + 1;
        let Some(record) = parse_line(raw) else {
            problems.push(format!(
                "line {number}: not a record {{\"step\":N,\"type\":T,\"text\":S}}"
            ));
            continue;
        };
        if line(&record) != raw {
            problems.push(format!("line {number}: not the canonical serialization"));
        }
        let expected = u64::try_from(index).unwrap();
        if record.step != expected {
            problems.push(format!(
                "line {number}: step {} where {} was expected",
                decimal(record.step),
                decimal(expected)
            ));
        }
        if let Err(problem) = text_problem(record.kind, &record.text, record.step, journey) {
            problems.push(format!("line {number}: {problem}"));
        }
        records.push(record);
    }
    if problems.is_empty() {
        Ok(records)
    } else {
        Err(problems)
    }
}

fn parse_line(raw: &str) -> Option<Record> {
    let value: serde_json::Value = serde_json::from_str(raw).ok()?;
    let object = value.as_object()?;
    if object.len() != 3 {
        return None;
    }
    Some(Record {
        step: object.get("step")?.as_u64()?,
        kind: Kind::parse(object.get("type")?.as_str()?)?,
        text: object.get("text")?.as_str()?.to_owned(),
    })
}

/// What the environment asks of a golden test: the directory of
/// `SKYOAUTH_DEMO_OUT`, if set, and whether `SKYOAUTH_DEMO_BLESS=1` is set.
pub(super) struct Mode {
    pub(super) out: Option<PathBuf>,
    pub(super) bless: bool,
}

impl Mode {
    /// The mode the environment sets; panics on an empty or non-directory
    /// `SKYOAUTH_DEMO_OUT`, and on any `SKYOAUTH_DEMO_BLESS` but `1` or
    /// one where `CI` is set.
    pub(super) fn from_env() -> Self {
        Self {
            out: out_dir(),
            bless: bless(),
        }
    }
}

/// The gate of the module docs, for a journey's golden test: the format
/// and redaction checks, then the copy to `SKYOAUTH_DEMO_OUT`, then the
/// bless or the comparison with the committed golden.
pub(super) fn finish(transcript: &Transcript, secrets: &Secrets) {
    let journey = transcript.journey();
    finish_with(
        transcript,
        secrets,
        &journey.golden_path(),
        &journey.golden_display(),
        &Mode::from_env(),
    );
}

/// [`finish`] with the golden at `golden` (shown as `shown`) and the mode
/// given: the runner's own tests pass a scratch golden.
pub(super) fn finish_with(
    transcript: &Transcript,
    secrets: &Secrets,
    golden: &Path,
    shown: &str,
    mode: &Mode,
) {
    let journey = transcript.journey();
    let bytes = checked(transcript, secrets);
    if let Some(dir) = &mode.out {
        let dir = dir.join(journey.milestone_dir());
        fs::create_dir_all(&dir).unwrap_or_else(|err| {
            panic!("{OUT_VAR}: cannot create the milestone directory: {err}")
        });
        fs::write(dir.join(journey.file_name()), &bytes)
            .unwrap_or_else(|err| panic!("{OUT_VAR}: cannot write the transcript: {err}"));
    }
    if mode.bless {
        let parent = golden.parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        fs::write(golden, &bytes).unwrap();
        eprintln!("{BLESS_VAR}=1: wrote {shown}; review it with git diff");
        return;
    }
    let expected = match fs::read_to_string(golden) {
        Ok(expected) => expected,
        Err(err) => panic!(
            "no readable golden transcript {shown} ({err}); write it with {BLESS_VAR}=1 \
             (scripts/demo/README.md, \"Journeys and golden transcripts\") and review it"
        ),
    };
    assert!(
        expected == bytes,
        "the transcript of {} differs from its golden {shown} (- golden, + this run); if the \
         change is intended, rerun with {BLESS_VAR}=1 and review the diff:\n{}",
        journey.id,
        diff(&expected, &bytes)
    );
}

/// The two-run comparison of §6.6: both transcripts pass the format and
/// redaction checks and are byte-identical.
pub(super) fn assert_identical(first: &Transcript, second: &Transcript, secrets: &Secrets) {
    let first_bytes = checked(first, secrets);
    let second_bytes = checked(second, secrets);
    assert!(
        first_bytes == second_bytes,
        "two runs of {} gave different transcripts (- first run, + second run):\n{}",
        first.journey().id,
        diff(&first_bytes, &second_bytes)
    );
}

/// The serialized transcript, once it passed the format and redaction
/// checks; panics with their messages otherwise (which never repeat a
/// record's text).
fn checked(transcript: &Transcript, secrets: &Secrets) -> String {
    let journey = transcript.journey();
    let bytes = transcript.to_jsonl();
    let records = match check_format(journey, &bytes) {
        Ok(records) => records,
        Err(problems) => panic!(
            "the transcript of {} is not in the checker's format:\n{}",
            journey.id,
            problems.join("\n")
        ),
    };
    let raw: Vec<&str> = bytes.lines().collect();
    let leaks = redaction::check(&records, &raw, secrets);
    assert!(
        leaks.is_empty(),
        "the transcript of {} holds what it must never show (nothing was written):\n{}",
        journey.id,
        leaks.join("\n")
    );
    bytes
}

/// The directory of `SKYOAUTH_DEMO_OUT`, when it is set.
fn out_dir() -> Option<PathBuf> {
    let value = env::var_os(OUT_VAR)?;
    assert!(
        !value.is_empty(),
        "{OUT_VAR} is set but empty: unset it, or name an existing directory"
    );
    let dir = PathBuf::from(value);
    assert!(
        dir.is_dir(),
        "{OUT_VAR} does not name an existing directory"
    );
    Some(dir)
}

/// Whether `SKYOAUTH_DEMO_BLESS=1` is set; any other value fails, and so
/// does blessing where `CI` is set (a CI run compares, it never blesses).
fn bless() -> bool {
    let Some(value) = env::var_os(BLESS_VAR) else {
        return false;
    };
    assert!(value == "1", "{BLESS_VAR} must be unset or exactly 1");
    assert!(
        env::var_os("CI").is_none_or(|ci| ci.is_empty()),
        "{BLESS_VAR}=1 where CI is set: a CI run compares with the golden, it never writes it"
    );
    true
}

/// A line diff of `old` and `new` (longest common subsequence), with up
/// to two lines of context around each change: `- ` old only, `+ ` new
/// only, `  ` both, `@@ line N` the old line number of a hunk.
pub(super) fn diff(old: &str, new: &str) -> String {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    // lcs[i][j]: the length of the longest common subsequence of a[i..]
    // and b[j..].
    let mut lcs = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    // (tag, old line number, text) for every line of the edit script.
    let mut script: Vec<(char, usize, &str)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            script.push((' ', i + 1, a[i]));
            i += 1;
            j += 1;
        } else if i < a.len() && (j == b.len() || lcs[i + 1][j] >= lcs[i][j + 1]) {
            script.push(('-', i + 1, a[i]));
            i += 1;
        } else {
            script.push(('+', i + 1, b[j]));
            j += 1;
        }
    }
    let changed: Vec<usize> = script
        .iter()
        .enumerate()
        .filter(|(_, (tag, _, _))| *tag != ' ')
        .map(|(index, _)| index)
        .collect();
    if changed.is_empty() {
        return if old == new {
            "(no difference)".into()
        } else {
            "(the same lines; the final line feed differs)".into()
        };
    }
    let near = |index: usize| changed.iter().any(|&c| index + 2 >= c && index <= c + 2);
    let mut out = String::new();
    let mut last: Option<usize> = None;
    for (index, (tag, number, text)) in script.iter().enumerate() {
        if !near(index) {
            continue;
        }
        if last.is_none_or(|previous| previous + 1 != index) {
            out.push_str(&format!("@@ line {number}\n"));
        }
        out.push(*tag);
        out.push(' ');
        out.push_str(text);
        out.push('\n');
        last = Some(index);
    }
    out
}

#[test]
fn decimal_writes_integers_without_std_formatting() {
    for (n, text) in [
        (0, "0"),
        (7, "7"),
        (10, "10"),
        (1_234_567, "1234567"),
        (u64::MAX, "18446744073709551615"),
    ] {
        assert_eq!(decimal(n), text);
    }
}

#[test]
fn the_serialization_is_the_checkers_canonical_form() {
    static JOURNEY: Journey = Journey {
        milestone: "M1a",
        id: "M1a-99",
        title: "a format test",
    };
    let mut transcript = Transcript::new(&JOURNEY);
    transcript.caption("A \"quoted\" caption with a \\ backslash");
    transcript.output(&["first line", "second line"]);
    let bytes = transcript.to_jsonl();
    assert_eq!(
        bytes,
        concat!(
            "{\"step\":0,\"type\":\"chapter\",\"text\":\"M1a-99: a format test\"}\n",
            "{\"step\":1,\"type\":\"caption\",\"text\":\"A \\\"quoted\\\" caption with a \\\\ backslash\"}\n",
            "{\"step\":2,\"type\":\"output\",\"text\":\"first line\\nsecond line\"}\n",
        )
    );
    let parsed = check_format(&JOURNEY, &bytes).unwrap_or_else(|problems| panic!("{problems:?}"));
    assert!(parsed == transcript.records());
}

#[test]
fn the_format_check_refuses_a_gap_a_late_chapter_and_a_missing_one() {
    static JOURNEY: Journey = Journey {
        milestone: "M1a",
        id: "M1a-99",
        title: "a format test",
    };
    let chapter = "{\"step\":0,\"type\":\"chapter\",\"text\":\"M1a-99: a format test\"}\n";
    let caption = |step: &str| format!("{{\"step\":{step},\"type\":\"caption\",\"text\":\"x\"}}\n");
    let cases = [
        ("a gap", format!("{chapter}{}", caption("2"))),
        (
            "a repeated step",
            format!("{chapter}{}{}", caption("1"), caption("1")),
        ),
        ("no chapter", caption("0")),
        (
            "a second chapter",
            format!("{chapter}{}", chapter.replace("\"step\":0", "\"step\":1")),
        ),
        (
            "another journey's chapter",
            chapter.replace("M1a-99", "M1a-98"),
        ),
        ("no final line feed", chapter.trim_end().to_owned()),
        ("a fourth key", chapter.replace("}\n", ",\"at\":\"x\"}\n")),
        (
            "keys out of order",
            "{\"type\":\"chapter\",\"step\":0,\"text\":\"M1a-99: a format test\"}\n".into(),
        ),
        (
            "a line feed in a caption",
            format!("{chapter}{{\"step\":1,\"type\":\"caption\",\"text\":\"a\\nb\"}}\n"),
        ),
        (
            "a non-ASCII character",
            format!("{chapter}{{\"step\":1,\"type\":\"note\",\"text\":\"caf\u{e9}\"}}\n"),
        ),
    ];
    for (label, bytes) in cases {
        assert!(check_format(&JOURNEY, &bytes).is_err(), "{label}: accepted");
    }
}

#[test]
fn the_diff_names_the_changed_lines() {
    let old = "a\nb\nc\nd\ne\nf\ng\n";
    let new = "a\nb\nc\nD\ne\nf\ng\nh\n";
    assert_eq!(
        diff(old, new),
        "@@ line 2\n  b\n  c\n- d\n+ D\n  e\n  f\n  g\n+ h\n"
    );
}

/// A scratch transcript and a scratch golden path for the runner's own
/// tests, under the target's temporary directory (one file per test, so
/// parallel tests share none).
#[cfg(test)]
fn scratch(test: &str) -> (Transcript, PathBuf) {
    static JOURNEY: Journey = Journey {
        milestone: "M1a",
        id: "M1a-99",
        title: "a runner test",
    };
    let mut transcript = Transcript::new(&JOURNEY);
    transcript.caption("A caption");
    transcript.output(&["applied"]);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("demo-runner");
    fs::create_dir_all(&dir).unwrap();
    let golden = dir.join(format!("{test}.jsonl"));
    let _ = fs::remove_file(&golden);
    (transcript, golden)
}

#[cfg(test)]
const COMPARE: Mode = Mode {
    out: None,
    bless: false,
};

#[test]
fn a_matching_golden_passes() {
    let (transcript, golden) = scratch("a_matching_golden_passes");
    fs::write(&golden, transcript.to_jsonl()).unwrap();
    finish_with(&transcript, &Secrets::new(), &golden, "scratch", &COMPARE);
}

#[test]
#[should_panic(expected = "differs from its golden scratch")]
fn a_differing_golden_fails() {
    let (transcript, golden) = scratch("a_differing_golden_fails");
    fs::write(&golden, transcript.to_jsonl().replace("applied", "pending")).unwrap();
    finish_with(&transcript, &Secrets::new(), &golden, "scratch", &COMPARE);
}

#[test]
#[should_panic(expected = "no readable golden transcript scratch")]
fn a_missing_golden_fails() {
    let (transcript, golden) = scratch("a_missing_golden_fails");
    finish_with(&transcript, &Secrets::new(), &golden, "scratch", &COMPARE);
}

#[test]
fn blessing_writes_the_golden_that_then_matches() {
    let (transcript, golden) = scratch("blessing_writes_the_golden_that_then_matches");
    let bless = Mode {
        out: None,
        bless: true,
    };
    finish_with(&transcript, &Secrets::new(), &golden, "scratch", &bless);
    assert!(fs::read_to_string(&golden).unwrap() == transcript.to_jsonl());
    finish_with(&transcript, &Secrets::new(), &golden, "scratch", &COMPARE);
}

#[test]
#[should_panic(expected = "gave different transcripts")]
fn differing_runs_fail() {
    let (first, _) = scratch("differing_runs_fail");
    let mut second = Transcript::new(first.journey());
    second.caption("A caption");
    second.output(&["pending"]);
    assert_identical(&first, &second, &Secrets::new());
}
