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
//! 3. When `SKYOAUTH_DEMO_OUT` ([`OUT_VAR`]) is set, it must name an
//!    existing directory (an empty value is an error, not "unset") apart
//!    from the golden tree: one that is, lies in or holds
//!    `tests/demo/golden`, or whose copy's milestone directory or file
//!    resolves into it (a symlink, `..`, a relative path, a dangling
//!    symlink at the copy's file whose target would lie in it, a hard link
//!    of the golden), is refused before anything is written.
//! 4. Unless blessing, the golden is read and passes the same format and
//!    redaction checks (against the same secrets) before anything is
//!    written: a golden that fails them is reported by line or step and
//!    rule, with no diff, so no unchecked text is printed.
//! 5. The copy is written to `<dir>/<m>/<journey>.jsonl` (`<m>` the
//!    lower-case milestone, as under `tests/demo/golden/`), through a
//!    fresh staging file ([`stage`]: created exclusively, so never through
//!    a link planted under its name nor shared by two exports), written,
//!    synchronized and renamed into place, or removed if a step fails.
//! 6. With `SKYOAUTH_DEMO_BLESS=1` ([`BLESS_VAR`]) the transcript is
//!    written as the golden, `tests/demo/golden/<m>/<journey>.jsonl`, in
//!    place of the comparison; the blessed file is then reviewed with
//!    `git diff`. Any other value, or the variable set where `CI` or
//!    `GITHUB_ACTIONS` is present (with any value, empty included), fails
//!    the test. Otherwise the
//!    transcript is compared byte for byte with the golden, and a mismatch
//!    (or a missing golden) fails the test with a line diff of the two
//!    checked texts. There is no skip: unset variables mean "compare", and
//!    the journey always runs (layout §1.2, "never pass vacuously").
//!
//! The two-run test ([`assert_identical`]) checks both transcripts against
//! both runs' secrets before it prints a diff.
//!
//! nextest runs each test in its own process, in parallel: each journey
//! writes only its own file, and only its golden test writes (the two-run
//! test writes nothing), so no two tests share a file (§2).

use std::{
    env,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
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
/// Bytes of a serialized record, its line feed not counted (the checker's
/// `MAX_RECORD_BYTES`).
pub(super) const MAX_RECORD_BYTES: usize = 16384;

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
        let record = Record { step, kind, text };
        if line(&record).len() > MAX_RECORD_BYTES {
            panic!(
                "the {} record at step {step}: record longer than {MAX_RECORD_BYTES} bytes",
                kind.as_str()
            );
        }
        self.records.push(record);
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
            return Err(format!(
                "text line {} is {} characters, over the {MAX_COLUMNS}-column cap",
                index + 1,
                line.len()
            ));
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

/// Parses `bytes` back into records and checks the format: each line at
/// most [`MAX_RECORD_BYTES`] bytes and the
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
        if raw.len() > MAX_RECORD_BYTES {
            problems.push(format!(
                "line {number}: record longer than {MAX_RECORD_BYTES} bytes"
            ));
            continue;
        }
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
            // The step read is not printed: a malformed golden's number
            // could be anything, a configured value included. The message
            // is the Node checker's.
            problems.push(format!(
                "line {number}: \"step\" must be {} (steps count from 0 with no gap)",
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
            out: out_dir(&|name| env::var_os(name)),
            bless: bless(&|name| env::var_os(name)),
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
/// given: the runner's own tests pass a scratch golden. The golden lies in
/// `<tree>/<m>/`, `<tree>` its golden tree (`tests/demo/golden` for a
/// journey).
///
/// Order, so that nothing unchecked is written or printed and the golden is
/// never written outside a bless: this run's transcript is checked; an
/// `SKYOAUTH_DEMO_OUT` that overlaps the golden tree is refused
/// ([`refuse_overlap`]); the golden is read and checked like a transcript
/// ([`validate`], against the same secrets) before anything is written;
/// then the copy is written (to a fresh staging file renamed into place,
/// so never through a link, [`write_copy`]); then the golden is written (bless) or compared,
/// and only checked text reaches the diff.
pub(super) fn finish_with(
    transcript: &Transcript,
    secrets: &Secrets,
    golden: &Path,
    shown: &str,
    mode: &Mode,
) {
    let journey = transcript.journey();
    let bytes = checked(transcript, &[secrets]);
    if let Some(out) = &mode.out {
        refuse_overlap(out, journey, golden, shown);
    }
    let expected = if mode.bless {
        None
    } else {
        Some(read_golden(journey, golden, shown, secrets))
    };
    if let Some(out) = &mode.out {
        let dir = out.join(journey.milestone_dir());
        fs::create_dir_all(&dir).unwrap_or_else(|err| {
            panic!("{OUT_VAR}: cannot create the milestone directory: {err}")
        });
        write_copy(&dir, &journey.file_name(), &bytes)
            .unwrap_or_else(|err| panic!("{OUT_VAR}: cannot write the transcript: {err}"));
    }
    let Some(expected) = expected else {
        let parent = golden.parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        fs::write(golden, &bytes).unwrap();
        eprintln!("{BLESS_VAR}=1: wrote {shown}; review it with git diff");
        return;
    };
    assert!(
        expected == bytes,
        "the transcript of {} differs from its golden {shown} (- golden, + this run); if the \
         change is intended, rerun with {BLESS_VAR}=1 and review the diff:\n{}",
        journey.id,
        diff(&expected, &bytes)
    );
}

/// The most staging names [`stage`] tries before it gives up.
const STAGING_ATTEMPTS: u64 = 1024;

/// Writes `bytes` to `<dir>/<file>`: through a fresh staging file
/// ([`stage`]), written, synchronized and renamed into place ([`commit`]).
fn write_copy(dir: &Path, file: &str, bytes: &str) -> io::Result<()> {
    let (staging, handle) = stage(dir, file)?;
    commit(&staging, handle, bytes, &dir.join(file))
}

/// A new, empty staging file for `<dir>/<file>`: `.<file>.<pid>.<n>.partial`,
/// `<n>` the first number from 0 whose name no entry holds. It is created
/// exclusively (`create_new`, as `out_file::create_new` of the operator
/// creates its `--out` file), so an entry already under the name (a
/// symlink or a hard link to the golden, another export's staging file) is
/// never opened, followed or truncated: the name is skipped. Two exports
/// never share a staging file, whether they are two processes (two pids) or
/// two threads that race for one name (one of them gets `AlreadyExists`).
fn stage(dir: &Path, file: &str) -> io::Result<(PathBuf, File)> {
    let pid = decimal(u64::from(std::process::id()));
    for n in 0..STAGING_ATTEMPTS {
        let staging = dir.join(format!(".{file}.{pid}.{}.partial", decimal(n)));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging)
        {
            Ok(handle) => return Ok((staging, handle)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "every staging name is taken",
    ))
}

/// Writes `bytes` through `handle` (the staging file `staging`), synchronizes
/// it to the disk (as `out_file::write` of the operator) and renames it to
/// `dest`; when any step fails, removes the staging file, so none is left.
fn commit(staging: &Path, mut handle: File, bytes: &str, dest: &Path) -> io::Result<()> {
    let written = handle
        .write_all(bytes.as_bytes())
        .and_then(|()| handle.sync_all());
    drop(handle);
    let result = written.and_then(|()| fs::rename(staging, dest));
    if result.is_err() {
        let _ = fs::remove_file(staging);
    }
    result
}

/// The golden at `golden`, once it passed the format and redaction checks
/// of a transcript of `journey`; panics otherwise, naming each problem by
/// its line or step and rule (`golden line N: ...`, `golden step N: ...`),
/// never with its text, and without a diff.
fn read_golden(journey: &Journey, golden: &Path, shown: &str, secrets: &Secrets) -> String {
    let expected = match fs::read_to_string(golden) {
        Ok(expected) => expected,
        Err(err) => panic!(
            "no readable golden transcript {shown} ({err}); write it with {BLESS_VAR}=1 \
             (scripts/demo/README.md, \"Journeys and golden transcripts\") and review it"
        ),
    };
    match validate(journey, &expected, &[secrets]) {
        Ok(()) => expected,
        Err(Refusal::Format(problems)) => panic!(
            "the golden {shown} is not in the checker's format, so no diff is printed; if this \
             run is right, rerun with {BLESS_VAR}=1 and review the change:\n{}",
            prefixed("golden", &problems)
        ),
        Err(Refusal::Leaks(problems)) => panic!(
            "the golden {shown} holds what a transcript must never show, so no diff is printed:\n{}",
            prefixed("golden", &problems)
        ),
    }
}

/// Refuses an `SKYOAUTH_DEMO_OUT` directory `out` whose copy could touch
/// the golden tree of `golden` (`<tree>/<m>/<file>`), all paths resolved
/// (symlinks, `..`, relative paths): `out` inside the tree or holding it,
/// the copy's milestone directory or file resolving into it (a dangling
/// symlink at the file by [`link_target`]), or the copy's file a hard link
/// of the golden. Runs before anything is written.
fn refuse_overlap(out: &Path, journey: &Journey, golden: &Path, shown: &str) {
    let refuse = |what: &str| -> ! {
        panic!(
            "{OUT_VAR} overlaps the golden tree of {shown} ({what}): name a directory apart \
             from it; nothing was written"
        )
    };
    let tree = golden
        .parent()
        .and_then(Path::parent)
        .expect("a golden lies in <tree>/<milestone>/");
    let tree = fs::canonicalize(tree)
        .unwrap_or_else(|err| panic!("the golden tree of {shown} cannot be resolved: {err}"));
    let overlaps = |path: &Path| path.starts_with(&tree) || tree.starts_with(path);
    let dir =
        fs::canonicalize(out).unwrap_or_else(|err| panic!("{OUT_VAR} cannot be resolved: {err}"));
    if overlaps(&dir) {
        refuse("the directory");
    }
    let milestone = out.join(journey.milestone_dir());
    if fs::canonicalize(&milestone).is_ok_and(|path| overlaps(&path)) {
        refuse("its milestone directory");
    }
    let file = milestone.join(journey.file_name());
    if fs::canonicalize(&file).is_ok_and(|path| overlaps(&path)) {
        refuse("the copy's file");
    }
    // A symlink at the copy's file whose target does not exist yet:
    // canonicalizing it fails, so its target is resolved as far as it
    // exists. One that cannot be resolved is refused too.
    if fs::symlink_metadata(&file).is_ok_and(|meta| meta.file_type().is_symlink())
        && link_target(&file).is_none_or(|path| overlaps(&path))
    {
        refuse("the copy's file is a link that resolves into it");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(copy), Ok(original)) = (fs::metadata(&file), fs::metadata(golden))
            && copy.dev() == original.dev()
            && copy.ino() == original.ino()
        {
            refuse("the copy's file is a hard link of the golden");
        }
    }
}

/// Where the symlink `link` leads: each link of the chain followed (at
/// most 40, a relative target read from the link's directory), then the
/// longest part of the path that exists resolved (`canonicalize`) and the
/// rest, which does not exist yet, appended. `None` when the chain is
/// longer or a link cannot be read, or when the part that does not exist
/// holds a `..` (it cannot be resolved without the directories it names).
fn link_target(link: &Path) -> Option<PathBuf> {
    let mut path = link.to_path_buf();
    let mut hops = 0;
    while fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        hops += 1;
        if hops > 40 {
            return None;
        }
        let target = fs::read_link(&path).ok()?;
        path = path.parent()?.join(target);
    }
    let mut missing = Vec::new();
    let mut base = path.as_path();
    loop {
        if let Ok(mut resolved) = fs::canonicalize(base) {
            resolved.extend(missing.iter().rev());
            return Some(resolved);
        }
        missing.push(base.file_name()?.to_owned());
        base = base.parent()?;
    }
}

/// The two-run comparison of §6.6: both transcripts pass the format and
/// redaction checks, each against every run's secrets (`secrets`), before
/// anything is printed, and are byte-identical.
pub(super) fn assert_identical(first: &Transcript, second: &Transcript, secrets: &[&Secrets]) {
    let id = first.journey().id;
    let mut texts = Vec::new();
    for (who, transcript) in [("first run", first), ("second run", second)] {
        let bytes = transcript.to_jsonl();
        match validate(transcript.journey(), &bytes, secrets) {
            Ok(()) => texts.push(bytes),
            Err(Refusal::Format(problems)) => panic!(
                "two runs of {id}: the {who}'s transcript is not in the checker's format, so no \
                 diff is printed:\n{}",
                prefixed(who, &problems)
            ),
            Err(Refusal::Leaks(problems)) => panic!(
                "two runs of {id}: the {who}'s transcript holds what it must never show, so no \
                 diff is printed:\n{}",
                prefixed(who, &problems)
            ),
        }
    }
    assert!(
        texts[0] == texts[1],
        "two runs of {id} gave different transcripts (- first run, + second run):\n{}",
        diff(&texts[0], &texts[1])
    );
}

/// Why a text may not be written or printed: its format problems (then no
/// redaction check ran), or what it holds that it must never show. Each
/// message names a line or step and a rule, never the text.
enum Refusal {
    Format(Vec<String>),
    Leaks(Vec<String>),
}

/// The format check of a transcript of `journey`, then the redaction check
/// against each of `secrets` (each problem once).
fn validate(journey: &Journey, bytes: &str, secrets: &[&Secrets]) -> Result<(), Refusal> {
    let records = check_format(journey, bytes).map_err(Refusal::Format)?;
    let raw: Vec<&str> = bytes.lines().collect();
    let mut leaks: Vec<String> = Vec::new();
    for secrets in secrets {
        for leak in redaction::check(&records, &raw, secrets) {
            if !leaks.contains(&leak) {
                leaks.push(leak);
            }
        }
    }
    if leaks.is_empty() {
        Ok(())
    } else {
        Err(Refusal::Leaks(leaks))
    }
}

fn prefixed(who: &str, problems: &[String]) -> String {
    problems
        .iter()
        .map(|problem| format!("{who} {problem}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The serialized transcript, once it passed the format and redaction
/// checks; panics with their messages otherwise (which never repeat a
/// record's text).
fn checked(transcript: &Transcript, secrets: &[&Secrets]) -> String {
    let journey = transcript.journey();
    let bytes = transcript.to_jsonl();
    match validate(journey, &bytes, secrets) {
        Ok(()) => bytes,
        Err(Refusal::Format(problems)) => panic!(
            "the transcript of {} is not in the checker's format:\n{}",
            journey.id,
            problems.join("\n")
        ),
        Err(Refusal::Leaks(problems)) => panic!(
            "the transcript of {} holds what it must never show (nothing was written):\n{}",
            journey.id,
            problems.join("\n")
        ),
    }
}

/// How the runner reads an environment variable: the process environment
/// in a journey, a table in the runner's own tests.
type Lookup<'a> = &'a dyn Fn(&str) -> Option<OsString>;

/// The directory of `SKYOAUTH_DEMO_OUT`, when it is set; panics when it is
/// set but empty or names no existing directory.
fn out_dir(lookup: Lookup<'_>) -> Option<PathBuf> {
    let value = lookup(OUT_VAR)?;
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
/// does blessing where `CI` or `GITHUB_ACTIONS` is present, with any value,
/// empty included (a CI run compares, it never blesses).
fn bless(lookup: Lookup<'_>) -> bool {
    let Some(value) = lookup(BLESS_VAR) else {
        return false;
    };
    assert!(value == "1", "{BLESS_VAR} must be unset or exactly 1");
    assert!(
        lookup("CI").is_none() && lookup("GITHUB_ACTIONS").is_none(),
        "{BLESS_VAR}=1 where CI is set (CI or GITHUB_ACTIONS is present): a CI run compares \
         with the golden, it never writes it"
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
    let (transcript, _, golden) = scratch_tree(test);
    (transcript, golden)
}

/// [`scratch`] with its directory: `<dir>/golden/m1a/m1a-99.jsonl` is the
/// golden (not written), `<dir>/golden` its golden tree, as
/// `tests/demo/golden` is for a journey; `<dir>` is emptied first.
#[cfg(test)]
fn scratch_tree(test: &str) -> (Transcript, PathBuf, PathBuf) {
    static JOURNEY: Journey = Journey {
        milestone: "M1a",
        id: "M1a-99",
        title: "a runner test",
    };
    let mut transcript = Transcript::new(&JOURNEY);
    transcript.caption("A caption");
    transcript.output(&["applied"]);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("demo-runner")
        .join(test);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("golden").join("m1a")).unwrap();
    let golden = dir.join("golden").join("m1a").join("m1a-99.jsonl");
    (transcript, dir, golden)
}

/// The message of the panic `f` raised, or `None` when it returned.
#[cfg(test)]
pub(super) fn panic_message(f: impl FnOnce()) -> Option<String> {
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).err()?;
    Some(
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_default(),
    )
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
    assert_identical(&first, &second, &[&Secrets::new()]);
}

/// Finding 1 of the review of #260: an OUT directory that is, holds or
/// lies in the golden tree, or whose destination aliases the golden, is
/// refused before anything is written, and the golden stays as it was.
#[cfg(unix)]
#[test]
fn an_out_directory_overlapping_the_goldens_is_refused_before_any_write() {
    let (transcript, dir, golden) =
        scratch_tree("an_out_directory_overlapping_the_goldens_is_refused_before_any_write");
    let root = golden.parent().unwrap().parent().unwrap().to_owned();
    let work = dir.join("work");
    fs::create_dir_all(&work).unwrap();
    // A relative path from the current directory to the golden tree.
    let cwd = env::current_dir().unwrap();
    let mut relative = PathBuf::new();
    for _ in cwd.components().skip(1) {
        relative.push("..");
    }
    relative.push(root.strip_prefix("/").unwrap());
    std::os::unix::fs::symlink(&root, work.join("tree-link")).unwrap();
    // The two spellings below name a directory holding the golden tree
    // that holds no milestone directory of its own, so only the resolved
    // OUT directory itself shows the overlap.
    std::os::unix::fs::symlink(&dir, work.join("holder-link")).unwrap();
    fs::create_dir_all(work.join("milestone-link")).unwrap();
    std::os::unix::fs::symlink(root.join("m1a"), work.join("milestone-link").join("m1a")).unwrap();
    fs::create_dir_all(work.join("file-link").join("m1a")).unwrap();
    fs::create_dir_all(work.join("hard-link").join("m1a")).unwrap();
    let mismatching = transcript.to_jsonl().replace("applied", "pending");
    let cases: [(&str, PathBuf, bool); 12] = [
        ("the golden tree", root.clone(), false),
        (
            "a symlink to the golden tree",
            work.join("tree-link"),
            false,
        ),
        ("a path through ..", root.join("m1a").join(".."), false),
        ("a relative path", relative, false),
        (
            "a directory inside the golden tree",
            root.join("m1a"),
            false,
        ),
        ("a directory holding the golden tree", dir.clone(), false),
        (
            "a symlink to a directory holding the golden tree",
            work.join("holder-link"),
            false,
        ),
        (
            "a path through .. to a directory holding the golden tree",
            work.join(".."),
            false,
        ),
        (
            "a milestone directory linked into the goldens",
            work.join("milestone-link"),
            false,
        ),
        (
            "a destination file linked to the golden",
            work.join("file-link"),
            false,
        ),
        (
            "a destination file hard-linked to the golden",
            work.join("hard-link"),
            false,
        ),
        ("the golden tree, blessing", root.clone(), true),
    ];
    let mut wrong = Vec::new();
    for (label, out, bless) in cases {
        fs::write(&golden, &mismatching).unwrap();
        let dest = work.join("file-link").join("m1a").join("m1a-99.jsonl");
        let _ = fs::remove_file(&dest);
        std::os::unix::fs::symlink(&golden, &dest).unwrap();
        let dest = work.join("hard-link").join("m1a").join("m1a-99.jsonl");
        let _ = fs::remove_file(&dest);
        fs::hard_link(&golden, &dest).unwrap();
        let mode = Mode {
            out: Some(out),
            bless,
        };
        let message = panic_message(|| {
            finish_with(&transcript, &Secrets::new(), &golden, "scratch", &mode);
        });
        let kept = fs::read_to_string(&golden).unwrap() == mismatching;
        match message {
            Some(message) if message.contains("overlaps the golden") && kept => {}
            Some(message) => wrong.push(format!(
                "{label}: failed otherwise (golden kept: {kept}): {}",
                message.lines().next().unwrap_or_default()
            )),
            None => wrong.push(format!("{label}: passed (golden kept: {kept})")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// An OUT directory apart from the goldens gets the copy, and the
/// comparison still fails on a mismatch.
#[test]
fn an_out_directory_apart_from_the_goldens_gets_the_copy() {
    let (transcript, dir, golden) =
        scratch_tree("an_out_directory_apart_from_the_goldens_gets_the_copy");
    let out = dir.join("out");
    fs::create_dir_all(&out).unwrap();
    let mismatching = transcript.to_jsonl().replace("applied", "pending");
    fs::write(&golden, &mismatching).unwrap();
    let mode = Mode {
        out: Some(out.clone()),
        bless: false,
    };
    let message = panic_message(|| {
        finish_with(&transcript, &Secrets::new(), &golden, "scratch", &mode);
    })
    .expect("a mismatch passed");
    assert!(
        message.contains("differs from its golden scratch"),
        "{message}"
    );
    assert!(
        fs::read_to_string(out.join("m1a").join("m1a-99.jsonl")).unwrap() == transcript.to_jsonl()
    );
    assert!(fs::read_to_string(&golden).unwrap() == mismatching);
}

/// Finding 3: a golden that holds a secret, or is not in the format, is
/// reported by rule and position; none of its text is printed.
#[test]
fn a_golden_holding_a_secret_is_reported_without_its_text() {
    let (transcript, golden) = scratch("a_golden_holding_a_secret_is_reported_without_its_text");
    let secret = "golden-s3cr3t-0001";
    let mut secrets = Secrets::new();
    secrets.add("a test secret", secret);
    let jwt = [
        "ey",
        "JhbGciOiJFUzI1NiJ9.",
        "eyJzdWIiOiJ3bGQifQ.",
        "c2lnbmF0dXJl",
    ]
    .concat();
    let bytes = transcript.to_jsonl();
    let cases = [
        (
            "a registered value",
            bytes.replace("applied", &format!("applied {secret}")),
            "golden step 2: the value of a test secret",
            secret.to_owned(),
        ),
        (
            "a secret shape",
            bytes.replace("applied", &format!("applied {jwt}")),
            "golden step 2: JWT-shaped string",
            jwt.clone(),
        ),
        (
            "a fourth key",
            bytes.replace("\"applied\"}", &format!("\"applied\",\"x\":\"{secret}\"}}")),
            "golden line 3:",
            secret.to_owned(),
        ),
    ];
    let mut wrong = Vec::new();
    for (label, content, expected, value) in cases {
        fs::write(&golden, &content).unwrap();
        let message = panic_message(|| {
            finish_with(&transcript, &secrets, &golden, "scratch", &COMPARE);
        })
        .unwrap_or_default();
        // The records' texts: "A caption" and "applied" are in both.
        let printed = message.contains("A caption") || message.contains("applied");
        if !message.contains(expected) || message.contains(&value) || printed {
            wrong.push(format!(
                "{label}: names it: {}, prints the value: {}, prints a record: {printed}",
                message.contains(expected),
                message.contains(&value),
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Finding 3: the second run's transcript is checked against that run's
/// own secrets before any diff prints it.
#[test]
fn a_second_run_holding_its_own_secret_is_reported_without_its_text() {
    let (first, _) = scratch("a_second_run_holding_its_own_secret_is_reported_without_its_text");
    let secret = "second-run-s3cr3t-02";
    let first_secrets = Secrets::new();
    let mut second_secrets = Secrets::new();
    second_secrets.add("the second run's database", secret);
    let mut second = Transcript::new(first.journey());
    second.caption("A caption");
    second.output(&[format!("applied {secret}")]);
    // As the journey's two-run test calls it: with both runs' secrets.
    let message = panic_message(|| {
        assert_identical(&first, &second, &[&first_secrets, &second_secrets]);
    })
    .expect("two different runs passed");
    assert!(!message.contains(secret), "the secret was printed");
    assert!(
        message.contains("second run step 2: the value of the second run's database"),
        "{message}"
    );
}

/// A lookup of the variables `vars` (name, value), as the environment
/// would answer.
#[cfg(test)]
fn table<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
    move |name| {
        vars.iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| OsString::from(value))
    }
}

/// A label, the variables set, and the expected panic message part.
#[cfg(test)]
type EnvCase<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a str);

/// Finding 5 and D3/D4 of the review of #260: blessing needs exactly `1`,
/// and is refused where `CI` is present (empty included) or
/// `GITHUB_ACTIONS` is present.
#[test]
fn blessing_is_refused_in_ci_and_needs_exactly_one() {
    assert!(bless(&table(&[(BLESS_VAR, "1")])));
    assert!(!bless(&table(&[])));
    assert!(!bless(&table(&[("CI", ""), ("GITHUB_ACTIONS", "true")])));
    let refused: [EnvCase<'_>; 9] = [
        (
            "CI empty",
            &[(BLESS_VAR, "1"), ("CI", "")],
            "where CI is set",
        ),
        (
            "CI true",
            &[(BLESS_VAR, "1"), ("CI", "true")],
            "where CI is set",
        ),
        (
            "GITHUB_ACTIONS true",
            &[(BLESS_VAR, "1"), ("GITHUB_ACTIONS", "true")],
            "where CI is set",
        ),
        (
            "GITHUB_ACTIONS empty",
            &[(BLESS_VAR, "1"), ("GITHUB_ACTIONS", "")],
            "where CI is set",
        ),
        (
            "a value but 1",
            &[(BLESS_VAR, "yes")],
            "must be unset or exactly 1",
        ),
        (
            "an empty value",
            &[(BLESS_VAR, "")],
            "must be unset or exactly 1",
        ),
        (
            "1 after a space",
            &[(BLESS_VAR, " 1")],
            "must be unset or exactly 1",
        ),
        (
            "1 before a space",
            &[(BLESS_VAR, "1 ")],
            "must be unset or exactly 1",
        ),
        (
            "1 before a line feed",
            &[(BLESS_VAR, "1\n")],
            "must be unset or exactly 1",
        ),
    ];
    let mut wrong = Vec::new();
    for (label, vars, expected) in refused {
        let message = panic_message(|| {
            bless(&table(vars));
        });
        if !message.as_deref().is_some_and(|m| m.contains(expected)) {
            wrong.push(format!("{label}: {message:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// D3: `SKYOAUTH_DEMO_OUT` set but empty, or naming no directory, is
/// refused; unset means no copy.
#[test]
fn an_empty_or_missing_out_directory_is_refused() {
    let (_, dir, golden) = scratch_tree("an_empty_or_missing_out_directory_is_refused");
    assert!(out_dir(&table(&[])).is_none());
    let here = dir.to_str().unwrap();
    assert!(out_dir(&table(&[(OUT_VAR, here)])) == Some(dir.clone()));
    let missing = dir.join("missing");
    let file = golden.to_str().unwrap();
    fs::write(&golden, "x").unwrap();
    let refused: [(&str, &str, &str); 3] = [
        ("empty", "", "set but empty"),
        (
            "missing",
            missing.to_str().unwrap(),
            "does not name an existing directory",
        ),
        ("a file", file, "does not name an existing directory"),
    ];
    let mut wrong = Vec::new();
    for (label, value, expected) in refused {
        let message = panic_message(|| {
            out_dir(&table(&[(OUT_VAR, value)]));
        });
        if !message.as_deref().is_some_and(|m| m.contains(expected)) {
            wrong.push(format!("{label}: {message:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// D3: a transcript that fails the redaction check is not copied to
/// `SKYOAUTH_DEMO_OUT`, compared or blessed: the test fails and no file is
/// written (the golden stays as it was).
#[test]
fn a_leaking_transcript_writes_nothing() {
    let (_, dir, golden) = scratch_tree("a_leaking_transcript_writes_nothing");
    let secret = "leaking-s3cr3t-0003";
    let mut secrets = Secrets::new();
    secrets.add("a test secret", secret);
    let (clean, _) = scratch("a_leaking_transcript_writes_nothing_clean");
    let mut leaking = Transcript::new(clean.journey());
    leaking.caption("A caption");
    leaking.output(&[format!("applied {secret}")]);
    fs::write(&golden, clean.to_jsonl()).unwrap();
    let out = dir.join("out");
    fs::create_dir_all(&out).unwrap();
    for bless in [false, true] {
        let mode = Mode {
            out: Some(out.clone()),
            bless,
        };
        let message = panic_message(|| {
            finish_with(&leaking, &secrets, &golden, "scratch", &mode);
        })
        .expect("a leaking transcript passed");
        assert!(
            message.contains("step 2: the value of a test secret"),
            "{message}"
        );
        assert!(!message.contains(secret), "the secret was printed");
        assert!(
            fs::read_dir(&out).unwrap().next().is_none(),
            "bless {bless}: something was written to the OUT directory"
        );
        assert!(fs::read_to_string(&golden).unwrap() == clean.to_jsonl());
    }
}

/// Item 4 and D6 of the review of #260: a record is at most 16384 bytes
/// as serialized (the checker's `MAX_RECORD_BYTES`): the format check
/// refuses a longer one, and the emitter never writes one.
#[test]
fn a_record_over_the_byte_cap_is_refused() {
    static JOURNEY: Journey = Journey {
        milestone: "M1a",
        id: "M1a-99",
        title: "a cap test",
    };
    // Lines of 100 characters, as the Node test's, and one shorter line,
    // to `bytes` bytes as serialized.
    let lines_of = |bytes: usize| {
        let frame = "{\"step\":1,\"type\":\"output\",\"text\":\"\"}".len();
        let full = (bytes - frame - 1) / 102;
        let mut lines = vec!["y".repeat(100); full];
        lines.push("y".repeat(bytes - frame - full * 102));
        lines
    };
    let mut wrong = Vec::new();
    for (bytes, accepted) in [(16_384, true), (16_385, false)] {
        let mut transcript = Transcript::new(&JOURNEY);
        let lines = lines_of(bytes);
        let emitted = panic_message(|| transcript.output(&lines));
        let line = transcript.to_jsonl().lines().nth(1).map(str::len);
        let chapter = transcript.to_jsonl();
        let record = {
            let mut t = Transcript::new(&JOURNEY);
            t.records.push(Record {
                step: 1,
                kind: Kind::Output,
                text: lines.join("\n"),
            });
            t.to_jsonl()
        };
        let size = record.lines().nth(1).unwrap().len();
        assert!(size == bytes, "the test built {size} bytes, not {bytes}");
        let checked = check_format(&JOURNEY, &record);
        match (accepted, emitted, checked) {
            (true, None, Ok(_)) if line == Some(bytes) => {}
            (false, Some(m), Err(problems))
                if m.contains("record longer than 16384 bytes")
                    && problems == ["line 2: record longer than 16384 bytes"]
                    && chapter.lines().count() == 1 => {}
            (_, emitted, checked) => wrong.push(format!(
                "{bytes} bytes: emitter {emitted:?}, format check {:?}",
                checked.err()
            )),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// P1 of the last review of #260 (a): an entry planted where the copy is
/// staged, a symlink or a hard link to the golden, never lets the copy
/// reach the golden. The names planted are the legacy fixed one and the
/// first names this process stages under. The copy is still written, as a
/// file of its own, and the comparison still fails on the mismatch.
#[cfg(unix)]
#[test]
fn a_planted_staging_entry_never_reaches_the_golden() {
    use std::os::unix::fs::MetadataExt as _;
    let (transcript, dir, golden) =
        scratch_tree("a_planted_staging_entry_never_reaches_the_golden");
    let mismatching = transcript.to_jsonl().replace("applied", "pending");
    let file = transcript.journey().file_name();
    let mut wrong = Vec::new();
    for link in ["symlink", "hard link"] {
        fs::write(&golden, &mismatching).unwrap();
        let out = dir.join("out");
        let _ = fs::remove_dir_all(&out);
        let milestone = out.join("m1a");
        fs::create_dir_all(&milestone).unwrap();
        let mut planted = vec![format!(".{file}.partial")];
        for n in 0..3 {
            planted.push(format!(".{file}.{}.{n}.partial", std::process::id()));
        }
        for name in &planted {
            let at = milestone.join(name);
            if link == "symlink" {
                std::os::unix::fs::symlink(&golden, &at).unwrap();
            } else {
                fs::hard_link(&golden, &at).unwrap();
            }
        }
        let mode = Mode {
            out: Some(out.clone()),
            bless: false,
        };
        let message = panic_message(|| {
            finish_with(&transcript, &Secrets::new(), &golden, "scratch", &mode);
        })
        .unwrap_or_default();
        if fs::read_to_string(&golden).unwrap() != mismatching {
            wrong.push(format!("{link}: the golden changed"));
        }
        if !message.contains("differs from its golden") {
            wrong.push(format!(
                "{link}: not the comparison's failure: {}",
                message.lines().next().unwrap_or_default()
            ));
        }
        let copy = milestone.join(&file);
        match fs::symlink_metadata(&copy) {
            Ok(meta) if meta.file_type().is_file() && meta.nlink() == 1 => {
                if fs::read_to_string(&copy).unwrap() != transcript.to_jsonl() {
                    wrong.push(format!("{link}: the copy is not the transcript"));
                }
            }
            Ok(_) => wrong.push(format!("{link}: the copy is a link, not a file of its own")),
            Err(err) => wrong.push(format!("{link}: no copy ({err})")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// P1 (b): two exports to one destination, each staged before either is
/// renamed (the interleaving of two concurrent exports where they could
/// meet), get two staging files; each rename leaves a complete file.
#[test]
fn two_exports_to_one_destination_never_share_a_staging_file() {
    let (_, dir, _) = scratch_tree("two_exports_to_one_destination_never_share_a_staging_file");
    let dest_dir = dir.join("out");
    fs::create_dir_all(&dest_dir).unwrap();
    let dest = dest_dir.join("m1a-99.jsonl");
    let long = "the first export, the longer of the two\n".repeat(4);
    let short = "the second export\n".to_owned();
    let mut wrong = Vec::new();
    let (first, first_handle) = stage(&dest_dir, "m1a-99.jsonl").unwrap();
    let (second, second_handle) = stage(&dest_dir, "m1a-99.jsonl").unwrap();
    if first == second {
        wrong.push("both exports staged in one file".to_owned());
    }
    if let Err(err) = commit(&first, first_handle, &long, &dest) {
        wrong.push(format!("the first rename failed: {err}"));
    }
    if fs::read_to_string(&dest).ok().as_deref() != Some(long.as_str()) {
        wrong.push("after the first export the file is not its text".to_owned());
    }
    if let Err(err) = commit(&second, second_handle, &short, &dest) {
        wrong.push(format!("the second rename failed: {err}"));
    }
    if fs::read_to_string(&dest).ok().as_deref() != Some(short.as_str()) {
        wrong.push("after the second export the file is not its text".to_owned());
    }
    let left: Vec<_> = fs::read_dir(&dest_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name != "m1a-99.jsonl")
        .collect();
    if !left.is_empty() {
        wrong.push(format!("{} staging file(s) left", left.len()));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// P1: a copy that cannot be renamed into place (the destination is a
/// directory that holds a file) leaves no staging file behind.
#[test]
fn a_failed_copy_leaves_no_staging_file() {
    let (_, dir, _) = scratch_tree("a_failed_copy_leaves_no_staging_file");
    let dest_dir = dir.join("out");
    fs::create_dir_all(dest_dir.join("m1a-99.jsonl")).unwrap();
    fs::write(dest_dir.join("m1a-99.jsonl").join("keep"), "x").unwrap();
    assert!(write_copy(&dest_dir, "m1a-99.jsonl", "a transcript\n").is_err());
    let left: Vec<_> = fs::read_dir(&dest_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name != "m1a-99.jsonl")
        .collect();
    assert!(left.is_empty(), "{} staging file(s) left", left.len());
}

/// P2 of the last review of #260 (a): a malformed golden's step number,
/// here a configured secret, is never printed: the message names the line
/// and the step expected there.
#[test]
fn a_golden_step_number_is_never_printed() {
    let (transcript, golden) = scratch("a_golden_step_number_is_never_printed");
    let number = "3141592653589";
    let mut secrets = Secrets::new();
    secrets.add("a configured number", number);
    let mut lines: Vec<String> = transcript.to_jsonl().lines().map(str::to_owned).collect();
    lines[1] = lines[1].replacen("\"step\":1", &format!("\"step\":{number}"), 1);
    fs::write(&golden, lines.join("\n") + "\n").unwrap();
    let message = panic_message(|| {
        finish_with(&transcript, &secrets, &golden, "scratch", &COMPARE);
    })
    .expect("a malformed golden passed");
    assert!(!message.contains(number), "the step number was printed");
    assert!(
        message.contains("golden line 2: \"step\" must be 1"),
        "{message}"
    );
}

/// Every file under `dir`, recursively, as paths (a symlink listed, not
/// followed): the golden tree before and after a refused export.
#[cfg(test)]
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if fs::symlink_metadata(&path).unwrap().is_dir() {
            found.extend(files_under(&path));
        } else {
            found.push(path);
        }
    }
    found.sort();
    found
}

/// Follow-up to #260 (B1, mutant M13): the copy's destination is a
/// dangling symlink whose target, not yet existing, lies in the golden
/// tree. The export is refused before anything is written: the golden is
/// unchanged, no file is created in the golden tree, and nothing is staged.
/// Below that check, the staged write never writes through such a link
/// either: it replaces the link with a file of its own and never creates
/// the link's target.
#[cfg(unix)]
#[test]
fn a_dangling_destination_link_into_the_goldens_is_refused_before_any_write() {
    let (transcript, dir, golden) =
        scratch_tree("a_dangling_destination_link_into_the_goldens_is_refused_before_any_write");
    let root = golden.parent().unwrap().parent().unwrap().to_owned();
    let mismatching = transcript.to_jsonl().replace("applied", "pending");
    fs::write(&golden, &mismatching).unwrap();
    let tree_before = files_under(&root);
    let cases: [(&str, PathBuf); 4] = [
        (
            "a new file in the golden's milestone directory",
            root.join("m1a").join("m1a-98.jsonl"),
        ),
        (
            "a file in a milestone directory not yet created",
            root.join("m1z").join("m1a-99.jsonl"),
        ),
        (
            "a relative target",
            Path::new("..")
                .join("..")
                .join("golden")
                .join("m1a")
                .join("m1a-97.jsonl"),
        ),
        (
            "a target through a missing directory and .., not resolvable",
            root.join("m1z").join("..").join("m1a").join("m1a-96.jsonl"),
        ),
    ];
    let mut wrong = Vec::new();
    for (label, target) in &cases {
        let out = dir.join("out");
        let _ = fs::remove_dir_all(&out);
        fs::create_dir_all(out.join("m1a")).unwrap();
        let dest = out.join("m1a").join("m1a-99.jsonl");
        std::os::unix::fs::symlink(target, &dest).unwrap();
        let mode = Mode {
            out: Some(out.clone()),
            bless: false,
        };
        let message = panic_message(|| {
            finish_with(&transcript, &Secrets::new(), &golden, "scratch", &mode);
        })
        .unwrap_or_default();
        if !message.contains("overlaps the golden") {
            wrong.push(format!(
                "{label}: not refused: {}",
                message.lines().next().unwrap_or_default()
            ));
        }
        if fs::read_to_string(&golden).unwrap() != mismatching {
            wrong.push(format!("{label}: the golden changed"));
        }
        if files_under(&root) != tree_before {
            wrong.push(format!("{label}: a file was created in the golden tree"));
        }
        if files_under(&out) != vec![dest.clone()] {
            wrong.push(format!(
                "{label}: something was written to the output directory"
            ));
        }
    }
    // The staged write alone, below the check.
    let (label, target) = &cases[0];
    let out = dir.join("out");
    let _ = fs::remove_dir_all(&out);
    fs::create_dir_all(out.join("m1a")).unwrap();
    let dest = out.join("m1a").join("m1a-99.jsonl");
    std::os::unix::fs::symlink(target, &dest).unwrap();
    match write_copy(&out.join("m1a"), "m1a-99.jsonl", "a transcript\n") {
        Ok(()) => {
            let meta = fs::symlink_metadata(&dest).unwrap();
            if !meta.file_type().is_file() || fs::read_to_string(&dest).unwrap() != "a transcript\n"
            {
                wrong.push(format!(
                    "{label}, staged write: the link was not replaced by the copy"
                ));
            }
        }
        Err(err) => wrong.push(format!("{label}, staged write: failed: {err}")),
    }
    if files_under(&root) != tree_before {
        wrong.push(format!(
            "{label}, staged write: a file was created in the golden tree"
        ));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Follow-up to #260 (B2, mutant M16): `<OUT>/m1a` is a symlink to an
/// existing directory inside the golden tree that holds no file of this
/// journey, so only the milestone directory check sees the overlap (the
/// copy's file does not exist there yet). Refused before anything is
/// written: the golden is intact and the directory stays empty.
#[cfg(unix)]
#[test]
fn a_milestone_directory_linked_inside_the_goldens_is_refused_before_any_write() {
    let (transcript, dir, golden) =
        scratch_tree("a_milestone_directory_linked_inside_the_goldens_is_refused_before_any_write");
    let root = golden.parent().unwrap().parent().unwrap().to_owned();
    fs::write(&golden, transcript.to_jsonl()).unwrap();
    fs::create_dir_all(root.join("m1b")).unwrap();
    let tree_before = files_under(&root);
    let out = dir.join("out");
    fs::create_dir_all(&out).unwrap();
    std::os::unix::fs::symlink(root.join("m1b"), out.join("m1a")).unwrap();
    let mode = Mode {
        out: Some(out),
        bless: false,
    };
    let message = panic_message(|| {
        finish_with(&transcript, &Secrets::new(), &golden, "scratch", &mode);
    })
    .unwrap_or_default();
    let mut wrong = Vec::new();
    if !message.contains("overlaps the golden") || !message.contains("milestone directory") {
        wrong.push(format!(
            "not refused by the milestone check: {}",
            message.lines().next().unwrap_or_default()
        ));
    }
    if fs::read_to_string(&golden).unwrap() != transcript.to_jsonl() {
        wrong.push("the golden changed".to_owned());
    }
    if files_under(&root) != tree_before {
        wrong.push("a file was created in the golden tree".to_owned());
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
