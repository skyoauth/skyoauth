//! Redaction at the source for the demo journeys
//! (docs/proposals/demo-walkthroughs.md §2, part 2): a helper module of the
//! `pg` target, not a scenario (no name matching `a\d\d_`).
//!
//! The runner ([`super::runner`]) never writes a transcript before
//! [`check`] passes it, and a journey shows a token or a cookie only
//! through [`token`], as its type, audience and scope with the value
//! replaced. Private keys and signatures are never passed to the
//! transcript at all; a journey that handles one registers it here
//! ([`Secrets::add`]) so that a slip is caught.
//!
//! # The vocabulary: the checker's own rules, mirrored once
//!
//! The rules are those of `scripts/demo/transcript.mjs`, the checker CI
//! runs over every committed transcript (`demo-transcripts` in `ci.yml`).
//! The `pg` target cannot run them there: the `scenarios-pg` job sets up
//! no Node before its tests, and a test that needed Node would either fail
//! without it or skip, and a skip is ruled out (layout §1.2). So they are
//! written here a second time, in Rust, with no regex engine (the package
//! adds no dependency), and [`the_mirror_pins_the_checker_rules`] pins the
//! JavaScript declarations they were written from (FNV-1a digests of
//! their source text, read from the checker at test time): a change to
//! one fails the test until this mirror is reviewed and its pin updated.
//! What is mirrored, by the checker's names:
//!
//! - `SECRET_RULES` ([`secret_shapes`]): `PEM block`, `JWT-shaped
//!   string`, `Bearer credential` (`hasBearerCredential`: an
//!   `Authorization` field whose Bearer value is not exactly `<redacted>`,
//!   and a Bearer token elsewhere), `hex run of 96 or more digits
//!   (signature-sized)` and `base64url run of 86 or more characters
//!   (signature-sized)` (`hasLongBase64url`);
//! - `TIMESTAMP_RULES` ([`timestamp_shapes`], per line): a date with a
//!   time, an HTTP date, a time of day with seconds, a Unix time
//!   (`hasUnixTime`);
//! - the joined forms of `validateTranscript` ([`check`]): each record,
//!   each multi-line record with its line feeds removed, replaced by spaces
//!   and unindented ([`unindented`], the checker's `unindented`: each run of
//!   spaces after a line feed removed, then the line feeds, so a value
//!   printed over indented continuation lines is joined whole), each pair
//!   of adjacent records and each run of three or more `output` and `note`
//!   records, joined directly, with spaces, and each unindented then
//!   directly;
//! - the secret values (`secretVariants`, `pemVariants`, `valueForms`,
//!   `printableName`, `SECRET_KEYS`, `MIN_SECRET_LENGTH`): each value as
//!   given and JSON-escaped, a hex
//!   value also in upper and lower case, base64 and base64url, and each
//!   PEM block's body lines, joined body and DER bytes (hex in either case
//!   and base64url), each of these also in its printed form
//!   ([`printable`]: `<U+0009>` for a TAB, printable ASCII that the emitter
//!   lets through); the values are every string under a `seed`,
//!   `private_key`, `secret` or `password` key of every committed
//!   `*.test-key.json` (what CI passes as `--secret-file`), plus the
//!   values a journey registers;
//! - the labels (`rulesFor`, `nameMatchesSecret`, `printedMatchesSecret`,
//!   `secretsFromFile`): a value's label, or a test-key file's name or key
//!   path in a diagnostic, that holds a configured value or a secret shape
//!   is printed as a place instead (`<secret N>`, `test-key file #N`,
//!   `property #N`).
//!
//! Not mirrored, because a transcript of this runner cannot hold what they
//! are about: the character class (the emitter allows printable ASCII and
//! line feeds only, so the Unicode blanks of `BLANK_CHARS` cannot occur
//! either and are left out) and the allow marker (the emitter never writes
//! one). Each journey also passes the checker itself in CI,
//! through its golden file.
//!
//! # Pieces of a value: this mirror's own forms
//!
//! On top of the checker's forms, [`Secrets::add`] (a journey's values and
//! every committed test key's) registers forms the checker does not have
//! ([`fragment_forms`]; nothing of the checker changes, so the pin does
//! not either), so that a value printed in pieces is refused although no
//! record and no joined form holds it whole:
//!
//! - for an even-length hex value of at most 256 digits (a recovery seed,
//!   an operator key's seed, a signature), every window of 32 hex digits
//!   (128 bits) in either case, and every window of 21 characters (126
//!   bits) of its bytes from offset 0, 1 and 2 in base64 (padded; the
//!   unpadded form's windows are among them) and base64url: a half or a
//!   quarter of a signature, or a half of a seed, printed with a label or
//!   prose between the pieces (`seed_hi: ...` and `seed_lo: ...`, `part 2
//!   of 4: ...`), as a piece of the whole value's encoding or encoded alone
//!   (base64 aligns every three bytes: a piece of 16 bytes or more encoded
//!   alone shares its first 21 characters with the encoding from its offset
//!   modulo 3). A value shorter than a window has none (no value of 8 to 31
//!   characters);
//! - for every such value, its bytes (those it encodes when it is hex,
//!   else its own) in decimal as Rust's `Debug` prints a byte array, a byte
//!   slice or a `Vec<u8>` (`[81, 81, ...]`), and that list without its
//!   brackets (in prose, or at the start of a longer array); and, for a
//!   value of 16 to 128 bytes, every run of 16 of them as a list without
//!   brackets (half a seed printed as `{:?}` of its slice: 17 runs for a
//!   32-byte seed, 113 for 128 bytes).
//!
//! A piece is labelled like its value: a message names the value's label,
//! or `<secret N>` when the label holds a piece, never the piece. Not cut
//! into windows: a value that is not hex (a token, a password, a path, a
//! PEM block: its windows would hold text that is no secret, such as the
//! header of a JWT, the ASN.1 header every key of one type shares, or the
//! public key an EC private key holds and its certificate shows); a hex
//! value of more than 256 digits. A hex value that embeds public data (the
//! hex of a seed followed by its public key) is cut into windows all the
//! same, so its public part is refused too, which is why a PEM key is not
//! cut; no journey registers such a value. The machine-specific values below
//! ([`Secrets::for_database`]) get no fragment forms at all, neither
//! windows nor decimal lists (they are refused to keep a transcript
//! independent of the machine, not as secrets; the two-run and golden
//! comparisons catch them anyway). Still not found: a piece shorter than a
//! window (a quarter of a 32-byte seed: 16 hex digits, 11 base64
//! characters, 8 bytes in decimal; 31 hex digits or 20 base64 characters
//! of the whole encoding; fewer than 16 bytes encoded alone or in
//! decimal); a 16-byte run in decimal of a value of more than 128 bytes (a
//! PEM key of more than 128 characters is found in decimal only whole); a
//! PEM value's DER bytes in decimal (its decimal form is its text bytes);
//! a hex value's text bytes in decimal (its decimal form is the bytes it
//! encodes, not the ASCII codes of its digits); a value split by more than
//! line breaks and fixed-size windows can catch; a value in another
//! encoding (decimal one byte per line as `{:#?}` prints it, or without the
//! comma-space separator, octal, `b"..."` escapes, base32); the pieces of a
//! value that is not hex.
//!
//! # Machine-specific values
//!
//! On top of the checker's rules, [`Secrets::for_database`] refuses what
//! would tie a transcript to the machine or the run: the value of
//! `SKYOAUTH_IT_DATABASE_URL` (it holds a password), its user and password
//! together and its host and port as written, and, each alone as the
//! harness's parser decodes them (`PgConnectOptions`, percent-decoding
//! included), its user, its password, its database name and its host,
//! and for a Unix socket its directory (as given and without a trailing
//! `/`) and its socket file `<dir>/.s.PGSQL.<port>`;
//! the test database's and its template's names,
//! the package and workspace directories, the test binary's path, the
//! current and temporary directories, the home directory, the host name,
//! `SKYOAUTH_OPERATOR_BIN` and `SKYOAUTH_DEMO_OUT`. Like the checker's
//! `--secret-env`, a value shorter than [`MIN_SECRET_LENGTH`] characters is
//! not checked (it would match ordinary text): a process ID, a port alone,
//! `/tmp` or `/root`. The two-run comparison and the golden comparison
//! catch a value that changes between runs whatever its length.

use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
    str::FromStr,
};

use skyoauth_scenarios::pg::{IT_DATABASE_URL_VAR, TestDb};
use sqlx::{ConnectOptions, postgres::PgConnectOptions};

use super::runner::{Kind, Record};

/// The shortest value checked (the checker's `MIN_SECRET_LENGTH`).
pub(super) const MIN_SECRET_LENGTH: usize = 8;

/// The one value a token, a cookie or an `Authorization` Bearer field may
/// show (the checker's `REDACTED`).
pub(super) const REDACTED: &str = "<redacted>";

/// The keys whose string values are secrets in a `*.test-key.json` (the
/// checker's `SECRET_KEYS`).
const SECRET_KEYS: [&str; 4] = ["seed", "private_key", "secret", "password"];

/// The checker's rule names, as its messages give them.
pub(super) const PEM_BLOCK: &str = "PEM block";
pub(super) const JWT: &str = "JWT-shaped string";
pub(super) const BEARER: &str = "Bearer credential";
pub(super) const HEX_RUN: &str = "hex run of 96 or more digits (signature-sized)";
pub(super) const BASE64URL_RUN: &str = "base64url run of 86 or more characters (signature-sized)";
pub(super) const DATE_TIME: &str = "timestamp-like value (date and time)";
pub(super) const HTTP_DATE: &str = "timestamp-like value (HTTP date)";
pub(super) const TIME_OF_DAY: &str = "timestamp-like value (time of day)";
pub(super) const UNIX_TIME: &str = "timestamp-like value (Unix time)";

/// A token or a cookie as a transcript shows it: its type, audience and
/// scope, and [`REDACTED`] for its value. The value is registered in
/// `secrets`, so it is refused anywhere else in the transcript.
pub(super) fn token(
    secrets: &mut Secrets,
    kind: &str,
    audience: &str,
    scope: &str,
    value: &str,
) -> String {
    secrets.add(kind, value);
    format!("{kind}: audience {audience}, scope {scope}, value {REDACTED}")
}

/// The values a transcript must never hold, each with every form the
/// checker looks for (and, for [`Secrets::add`], the pieces of the module
/// docs), under a label that is never printed when it holds the value or
/// a piece of it.
pub(super) struct Secrets {
    entries: Vec<(String, Vec<String>)>,
    /// The test-key files read, for their `test-key file #N` label.
    files: usize,
}

impl Secrets {
    /// No value.
    pub(super) fn new() -> Self {
        Self {
            entries: Vec::new(),
            files: 0,
        }
    }

    /// The values of every committed test key and the machine-specific
    /// values of this run on `db` (the module docs).
    pub(super) fn for_database(db: &TestDb) -> Self {
        let mut secrets = Self::new();
        secrets.add_test_keys();
        secrets.add_database_url(&env::var(IT_DATABASE_URL_VAR).unwrap_or_default());
        let runtime_role = db.runtime_role_name();
        let database = runtime_role.strip_suffix("_runtime").unwrap_or_default();
        secrets.add_machine("the test database's name", database);
        secrets.add_machine("the template database's name", db.template());
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        secrets.add_path("the package directory", manifest);
        if let Some(root) = manifest.parent() {
            secrets.add_path("the workspace directory", root);
        }
        if let Ok(exe) = env::current_exe() {
            secrets.add_path("the test binary's path", &exe);
            if let Some(dir) = exe.parent() {
                secrets.add_path("the test binary's directory", dir);
            }
        }
        if let Ok(dir) = env::current_dir() {
            secrets.add_path("the current directory", &dir);
        }
        secrets.add_path("the temporary directory", &env::temp_dir());
        for name in [
            "HOME",
            "HOSTNAME",
            "SKYOAUTH_OPERATOR_BIN",
            super::runner::OUT_VAR,
        ] {
            if let Ok(value) = env::var(name) {
                secrets.add_machine(name, &value);
            }
        }
        if let Ok(hostname) = fs::read_to_string("/proc/sys/kernel/hostname") {
            secrets.add_machine("the host name", hostname.trim());
        }
        secrets
    }

    /// The machine-specific values of the PostgreSQL URL `url`.
    pub(super) fn add_database_url(&mut self, url: &str) {
        self.add_machine(IT_DATABASE_URL_VAR, url);
        if let Some((_, rest)) = url.split_once("://") {
            let authority = rest.split('/').next().unwrap_or_default();
            let (userinfo, host) = match authority.rsplit_once('@') {
                Some((userinfo, host)) => (userinfo, host),
                None => ("", authority),
            };
            self.add_machine("the database URL's user and password", userinfo);
            self.add_machine("the database URL's host and port", host);
            let hostname = host.rsplit_once(':').map_or(host, |(name, _)| name);
            self.add_machine("the database URL's host", hostname);
        }
        // Each part alone, as the harness's parser reads the URL
        // (`PgConnectOptions::from_str`, as `config_for` in `src/pg.rs`):
        // percent-decoded, the password also from a `password` parameter.
        // The parser keeps the password private: `to_url_lossy` writes it
        // back percent-encoded (every byte but ASCII letters and digits),
        // and [`percent_decode`] undoes exactly that.
        if let Ok(options) = PgConnectOptions::from_str(url) {
            self.add_machine("the database URL's user", options.get_username());
            if let Some(password) = options.to_url_lossy().password() {
                self.add_machine("the database URL's password", &percent_decode(password));
            }
            if let Some(database) = options.get_database() {
                self.add_machine("the database URL's database", database);
            }
            self.add_machine("the database URL's host", options.get_host());
            self.add_socket(&options);
        }
    }

    /// The Unix socket of `options`: the directory the parser keeps
    /// (`get_socket`, from a URL host or a `host` parameter that starts
    /// with `/`, percent-decoded), or else a host that is a path (one from
    /// `PGHOST`), as given and without a trailing `/`, and the socket file
    /// in it, `<dir>/.s.PGSQL.<port>`, as the parser derives it; each a
    /// machine value.
    fn add_socket(&mut self, options: &PgConnectOptions) {
        let socket = match options.get_socket() {
            Some(dir) => dir.to_str(),
            None => Some(options.get_host()).filter(|host| host.starts_with('/')),
        };
        if let Some(dir) = socket {
            let bare = dir.trim_end_matches('/');
            self.add_machine("the database URL's socket directory", dir);
            if bare != dir {
                self.add_machine("the database URL's socket directory", bare);
            }
            self.add_machine(
                "the database URL's socket file",
                &format!(
                    "{bare}/.s.PGSQL.{}",
                    super::runner::decimal(u64::from(options.get_port()))
                ),
            );
        }
    }

    /// `value` under `label`, with its variants (the checker's) and its
    /// fragment forms ([`fragment_forms`], this mirror's own); panics when
    /// it is shorter than [`MIN_SECRET_LENGTH`], as the checker refuses one.
    pub(super) fn add(&mut self, label: &str, value: &str) {
        assert!(
            value.len() >= MIN_SECRET_LENGTH,
            "{label}: a secret value is at least {MIN_SECRET_LENGTH} characters"
        );
        let mut forms = variants(value);
        forms.extend(fragment_forms(value));
        self.entries.push((label.to_owned(), printed_forms(forms)));
    }

    /// A machine-specific `value`: checked only when it has at least
    /// [`MIN_SECRET_LENGTH`] characters, as given, with no variants and no
    /// fragment forms (the module docs).
    fn add_machine(&mut self, label: &str, value: &str) {
        if value.len() >= MIN_SECRET_LENGTH {
            self.entries
                .push((label.to_owned(), printed_forms(vec![value.to_owned()])));
        }
    }

    fn add_path(&mut self, label: &str, path: &Path) {
        if let Some(path) = path.to_str() {
            self.add_machine(label, path.trim_end_matches('/'));
        }
    }

    /// Every string under a [`SECRET_KEYS`] key of every committed
    /// `*.test-key.json` under `tests/conformance/fixtures`, labelled as
    /// the checker labels a `--secret-file` value (`<file> <key path>`).
    /// Panics when there is no such file or value: CI fails the same way.
    pub(super) fn add_test_keys(&mut self) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/fixtures");
        let mut files = Vec::new();
        collect_test_keys(&root, &mut files);
        assert!(
            !files.is_empty(),
            "no *.test-key.json under tests/conformance/fixtures"
        );
        let before = self.entries.len();
        for file in files {
            self.add_test_key_file(&file);
        }
        assert!(self.entries.len() > before, "no test-key value found");
    }

    /// The secret values of one `*.test-key.json`, read with [`scan_json`]
    /// so that a key repeated in one object is seen: such a file is
    /// rejected (the checker's `secretsFromFile` keeps every value; a
    /// `serde_json::Value` would keep only the last, so a value could be
    /// missed). Panics, without a value, on a file that is not JSON.
    ///
    /// A diagnostic names the file and a key path as the checker's
    /// `secretsFromFile` does, never printing a configured value through
    /// them: the file by its printable name ([`printable`]), or as
    /// `test-key file #N` (N its 1-based place among the files this
    /// `Secrets` read; the checker's `--secret-file #N`) when the name
    /// holds a configured value or a secret shape ([`Self::name_matches`],
    /// with the values read so far, this file's included); a key path as
    /// [`Self::walk_test_key`] shows it, or as `property #N` (N its 1-based
    /// place among the file's properties, in file order) when it holds one.
    pub(super) fn add_test_key_file(&mut self, file: &Path) {
        self.files += 1;
        let index = self.files;
        let text = fs::read_to_string(file).unwrap();
        let name = printable(&file.file_name().unwrap().to_string_lossy());
        let json = scan_json(&text).unwrap_or_else(|at| {
            panic!(
                "{}: not JSON at byte {}",
                self.shown_file(&name, index),
                super::runner::decimal(at as u64)
            )
        });
        let mut properties = 0;
        self.walk_test_key((&name, index), "", &json, &mut properties);
    }

    /// The file `name` (the `index`-th read) as a diagnostic shows it.
    fn shown_file(&self, name: &str, index: usize) -> String {
        if self.name_matches(name) {
            format!("test-key file #{}", super::runner::decimal(index as u64))
        } else {
            name.to_owned()
        }
    }

    /// A key path's segments are shown as the checker shows them: a plain
    /// name (`[A-Za-z0-9_]`) as itself, any other as `<key N>`. A value's
    /// label is `<file> <key path>`, as the checker labels a
    /// `--secret-file` value; [`check`] hides a label that holds a
    /// configured value.
    fn walk_test_key(
        &mut self,
        file: (&str, usize),
        at: &str,
        node: &Json,
        properties: &mut usize,
    ) {
        match node {
            Json::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    self.walk_test_key(file, &format!("{at}[{index}]"), item, properties);
                }
            }
            Json::Object(entries) => {
                for (index, (key, value)) in entries.iter().enumerate() {
                    *properties += 1;
                    let plain = !key.is_empty()
                        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
                    let segment = if plain {
                        key.clone()
                    } else {
                        format!("<key {}>", index + 1)
                    };
                    let here = if at.is_empty() {
                        segment
                    } else {
                        format!("{at}.{segment}")
                    };
                    if entries[..index].iter().any(|(earlier, _)| earlier == key) {
                        let path = if self.name_matches(&here) {
                            format!("property #{}", super::runner::decimal(*properties as u64))
                        } else {
                            here
                        };
                        panic!(
                            "{}: duplicate property at {path}: a key repeated in one object",
                            self.shown_file(file.0, file.1)
                        );
                    }
                    match value {
                        Json::String(secret) if SECRET_KEYS.contains(&key.as_str()) => {
                            self.add(&format!("{} {here}", file.0), secret);
                        }
                        other => self.walk_test_key(file, &here, other, properties),
                    }
                }
            }
            _ => {}
        }
    }

    /// Whether `name` holds a secret shape or a configured value, as given
    /// or as printed: the checker's `printedMatchesSecret` (its
    /// `nameMatchesSecret`, on the name and on its `printableName`). Such
    /// a name is never printed.
    fn name_matches(&self, name: &str) -> bool {
        [name.to_owned(), printable(name)].iter().any(|form| {
            !secret_shapes(form, false).is_empty()
                || !secret_shapes(form, true).is_empty()
                || !self.hit(form).is_empty()
        })
    }

    /// Each value's label as [`check`] prints it: the label, or
    /// `<secret N>` (N its 1-based place among the values) when the label
    /// holds a secret shape or a configured value (any value's, its own
    /// included), as the checker's `rulesFor` names a value's rule.
    fn shown_labels(&self) -> Vec<String> {
        self.entries
            .iter()
            .enumerate()
            .map(|(index, (label, _))| {
                if self.name_matches(label) {
                    format!("<secret {}>", super::runner::decimal(index as u64 + 1))
                } else {
                    label.clone()
                }
            })
            .collect()
    }

    /// The places of the values `text` holds, in any of their forms.
    fn hit(&self, text: &str) -> Vec<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, (_, forms))| forms.iter().any(|form| text.contains(form.as_str())))
            .map(|(index, _)| index)
            .collect()
    }
}

/// A JSON value as [`scan_json`] reads it: an object keeps every entry,
/// in file order, a repeated key included.
enum Json {
    Scalar,
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

/// Parses `text` (RFC 8259) as the checker's `scanJson` does, keeping
/// every entry of an object; the error is the byte offset of the first
/// syntax error, never the text.
fn scan_json(text: &str) -> Result<Json, usize> {
    let mut scanner = Scanner {
        bytes: text.as_bytes(),
        at: 0,
    };
    let value = scanner.value(0)?;
    scanner.space();
    if scanner.at == scanner.bytes.len() {
        Ok(value)
    } else {
        Err(scanner.at)
    }
}

struct Scanner<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Scanner<'_> {
    fn space(&mut self) {
        while self
            .bytes
            .get(self.at)
            .is_some_and(|b| b" \t\n\r".contains(b))
        {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> Result<(), usize> {
        if self.bytes.get(self.at) == Some(&byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(self.at)
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, usize> {
        if depth > 128 {
            return Err(self.at);
        }
        self.space();
        match self.bytes.get(self.at) {
            Some(b'{') => {
                self.at += 1;
                let mut entries = Vec::new();
                self.space();
                if self.eat(b'}').is_ok() {
                    return Ok(Json::Object(entries));
                }
                loop {
                    self.space();
                    let key = self.string()?;
                    self.space();
                    self.eat(b':')?;
                    entries.push((key, self.value(depth + 1)?));
                    self.space();
                    if self.eat(b',').is_err() {
                        self.eat(b'}')?;
                        return Ok(Json::Object(entries));
                    }
                }
            }
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                self.space();
                if self.eat(b']').is_ok() {
                    return Ok(Json::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.space();
                    if self.eat(b',').is_err() {
                        self.eat(b']')?;
                        return Ok(Json::Array(items));
                    }
                }
            }
            Some(b'"') => Ok(Json::String(self.string()?)),
            _ => self.scalar(),
        }
    }

    /// `true`, `false`, `null` or a number
    /// (`-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`).
    fn scalar(&mut self) -> Result<Json, usize> {
        for word in [&b"true"[..], b"false", b"null"] {
            if self.bytes[self.at..].starts_with(word) {
                self.at += word.len();
                return Ok(Json::Scalar);
            }
        }
        let start = self.at;
        let digits = |s: &mut Self| {
            let from = s.at;
            while s.bytes.get(s.at).is_some_and(u8::is_ascii_digit) {
                s.at += 1;
            }
            s.at - from
        };
        let _ = self.eat(b'-');
        if self.eat(b'0').is_err() && digits(self) == 0 {
            return Err(start);
        }
        if self.eat(b'.').is_ok() && digits(self) == 0 {
            return Err(self.at);
        }
        if self.eat(b'e').is_ok() || self.eat(b'E').is_ok() {
            if self.eat(b'+').is_err() {
                let _ = self.eat(b'-');
            }
            if digits(self) == 0 {
                return Err(self.at);
            }
        }
        Ok(Json::Scalar)
    }

    fn hex4(&mut self) -> Result<u32, usize> {
        let digits = self.bytes.get(self.at..self.at + 4).ok_or(self.at)?;
        let text = std::str::from_utf8(digits).map_err(|_| self.at)?;
        if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(self.at);
        }
        self.at += 4;
        u32::from_str_radix(text, 16).map_err(|_| self.at)
    }

    fn string(&mut self) -> Result<String, usize> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            let start = self.at;
            while self
                .bytes
                .get(self.at)
                .is_some_and(|&b| b != b'"' && b != b'\\' && b >= 0x20)
            {
                self.at += 1;
            }
            out.push_str(std::str::from_utf8(&self.bytes[start..self.at]).map_err(|_| start)?);
            match self.bytes.get(self.at) {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.at += 1;
                    let escape = *self.bytes.get(self.at).ok_or(self.at)?;
                    self.at += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.hex4()?;
                            // A lone surrogate becomes U+FFFD, as
                            // `JSON.parse` keeps it unpaired.
                            let c = if (0xd800..0xdc00).contains(&unit)
                                && self.bytes[self.at..].starts_with(b"\\u")
                            {
                                let back = self.at;
                                self.at += 2;
                                let low = self.hex4()?;
                                if (0xdc00..0xe000).contains(&low) {
                                    char::from_u32(
                                        0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00),
                                    )
                                } else {
                                    self.at = back;
                                    None
                                }
                            } else {
                                char::from_u32(unit)
                            };
                            out.push(c.unwrap_or('\u{fffd}'));
                        }
                        _ => return Err(self.at - 1),
                    }
                }
                _ => return Err(self.at),
            }
        }
    }
}

/// `text` with each `%XX` replaced by its byte (a lone `%` kept);
/// invalid UTF-8 becomes U+FFFD, which no transcript holds.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if bytes[i] == b'%'
            && let (Some(hi), Some(lo)) = (
                bytes.get(i + 1).copied().and_then(hex),
                bytes.get(i + 2).copied().and_then(hex),
            )
        {
            out.push(u8::try_from(hi * 16 + lo).unwrap());
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn collect_test_keys(dir: &Path, files: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_test_keys(&path, files);
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".test-key.json"))
        {
            files.push(path);
        }
    }
}

/// Every problem of `records` (and their serialized lines `raw`, for the
/// values), as `step N: <rule>` or `steps N to M: <rule> across the
/// records`: never the text or the value, only the rule or the value's
/// label. A rule a record already broke is not reported again for a
/// window that holds the record (as the checker does). Empty when the
/// transcript may be written.
pub(super) fn check(records: &[Record], raw: &[&str], secrets: &Secrets) -> Vec<String> {
    let mut problems = Vec::new();
    let labels = secrets.shown_labels();
    let mut fired: Vec<BTreeSet<String>> = vec![BTreeSet::new(); records.len()];
    for (index, record) in records.iter().enumerate() {
        let at = format!("step {}", super::runner::decimal(record.step));
        let mut found = BTreeSet::new();
        for line in record.text.split('\n') {
            found.extend(timestamp_shapes(line).into_iter().map(str::to_owned));
        }
        let mut forms = vec![(record.text.clone(), false)];
        if record.text.contains('\n') {
            forms.push((record.text.replace('\n', ""), true));
            forms.push((record.text.replace('\n', " "), true));
            forms.push((unindented(&record.text), true));
        }
        for (form, joined) in &forms {
            found.extend(secret_shapes(form, *joined).into_iter().map(str::to_owned));
            found.extend(
                secrets
                    .hit(form)
                    .into_iter()
                    .map(|index| format!("the value of {}", labels[index])),
            );
        }
        if let Some(line) = raw.get(index) {
            found.extend(
                secrets
                    .hit(line)
                    .into_iter()
                    .map(|index| format!("the value of {}", labels[index])),
            );
        }
        for rule in &found {
            problems.push(format!("{at}: {rule}"));
        }
        fired[index] = found;
    }
    for (start, end) in windows(records) {
        let group = &records[start..end];
        let direct: String = group.iter().map(|r| r.text.replace('\n', "")).collect();
        let spaced = group
            .iter()
            .map(|r| r.text.replace('\n', " "))
            .collect::<Vec<_>>()
            .join(" ");
        let flush: String = group.iter().map(|r| unindented(&r.text)).collect();
        let mut found = BTreeSet::new();
        for form in [&direct, &spaced, &flush] {
            found.extend(secret_shapes(form, true).into_iter().map(str::to_owned));
            found.extend(
                secrets
                    .hit(form)
                    .into_iter()
                    .map(|index| format!("the value of {}", labels[index])),
            );
        }
        found.retain(|rule| fired[start..end].iter().all(|done| !done.contains(rule)));
        for rule in found {
            problems.push(format!(
                "steps {} to {}: {rule} across the records",
                super::runner::decimal(group[0].step),
                super::runner::decimal(group[group.len() - 1].step)
            ));
            for done in &mut fired[start..end] {
                done.insert(rule.clone());
            }
        }
    }
    problems
}

/// `text` with each run of spaces that follows a line feed removed, then
/// its line feeds removed (the checker's `unindented`): the lines of a value
/// printed over indented continuation lines, joined whole. Spaces anywhere
/// else, a record's own leading spaces included, are kept.
fn unindented(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut after_line_feed = false;
    for c in text.chars() {
        if c == '\n' {
            after_line_feed = true;
        } else if !(after_line_feed && c == ' ') {
            after_line_feed = false;
            out.push(c);
        }
    }
    out
}

/// The windows of [`check`] as index ranges: the pairs of adjacent
/// records, then the runs of three or more `output` and `note` records
/// (the checker's `recordWindows`, without the allow marker's stretches:
/// the emitter writes no marker).
fn windows(records: &[Record]) -> Vec<(usize, usize)> {
    let mut groups: Vec<(usize, usize)> = (1..records.len()).map(|i| (i - 1, i + 1)).collect();
    let mut start = 0;
    while start < records.len() {
        let mut end = start;
        while end < records.len() && records[end].kind.multiline() {
            end += 1;
        }
        if end - start >= 3 {
            groups.push((start, end));
        }
        start = end.max(start + 1);
    }
    groups
}

/// The checker's `SECRET_RULES` that `text` breaks, by name. `joined`:
/// `text` is a joined form, where an `Authorization` Bearer value need only
/// start with [`REDACTED`].
pub(super) fn secret_shapes(text: &str, joined: bool) -> Vec<&'static str> {
    let t = text.as_bytes();
    let mut names = Vec::new();
    if has_pem(t) {
        names.push(PEM_BLOCK);
    }
    if has_jwt(t) {
        names.push(JWT);
    }
    if has_bearer_credential(t, joined) {
        names.push(BEARER);
    }
    if longest_run(t, |b| b.is_ascii_hexdigit()).0 >= 96 {
        names.push(HEX_RUN);
    }
    if has_long_base64url(t) {
        names.push(BASE64URL_RUN);
    }
    names
}

/// The checker's `TIMESTAMP_RULES` that `line` breaks, by name.
pub(super) fn timestamp_shapes(line: &str) -> Vec<&'static str> {
    let t = line.as_bytes();
    let mut names = Vec::new();
    if (0..t.len()).any(|i| date_time_at(t, i)) {
        names.push(DATE_TIME);
    }
    if (0..t.len()).any(|i| http_date_at(t, i)) {
        names.push(HTTP_DATE);
    }
    if (0..t.len()).any(|i| time_of_day_at(t, i)) {
        names.push(TIME_OF_DAY);
    }
    if has_unix_time(t) {
        names.push(UNIX_TIME);
    }
    names
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// A blank of `BLANK_CHARS` that ASCII text can hold: a space or a tab.
fn is_blank(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

fn is_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

/// JavaScript's `\b` before a word character at `i`.
fn boundary_before(t: &[u8], i: usize) -> bool {
    i == 0 || !is_word(t[i - 1])
}

/// JavaScript's `\b` after a word character ending before `i`.
fn boundary_after(t: &[u8], i: usize) -> bool {
    i >= t.len() || !is_word(t[i])
}

fn at_ignore_case(t: &[u8], i: usize, word: &[u8]) -> bool {
    t.len() >= i + word.len() && t[i..i + word.len()].eq_ignore_ascii_case(word)
}

fn digits_at(t: &[u8], i: usize, n: usize) -> bool {
    t.len() >= i + n && t[i..i + n].iter().all(u8::is_ascii_digit)
}

/// The end of the run of `class` bytes from `i`.
fn run_end(t: &[u8], mut i: usize, class: impl Fn(u8) -> bool) -> usize {
    while i < t.len() && class(t[i]) {
        i += 1;
    }
    i
}

/// The length and start of the longest run of `class` bytes.
fn longest_run(t: &[u8], class: impl Fn(u8) -> bool) -> (usize, usize) {
    let (mut best, mut best_at, mut i) = (0, 0, 0);
    while i < t.len() {
        let end = run_end(t, i, &class);
        if end - i > best {
            (best, best_at) = (end - i, i);
        }
        i = end.max(i + 1);
    }
    (best, best_at)
}

/// `-----BEGIN [A-Z0-9 ]*-----`.
fn has_pem(t: &[u8]) -> bool {
    let begin = b"-----BEGIN ";
    (0..t.len()).any(|i| {
        t[i..].starts_with(begin) && {
            let end = run_end(t, i + begin.len(), |b| {
                b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' '
            });
            t[end..].starts_with(b"-----")
        }
    })
}

/// `\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*`.
fn has_jwt(t: &[u8]) -> bool {
    (0..t.len()).any(|i| {
        if !(t[i..].starts_with(b"eyJ") && boundary_before(t, i)) {
            return false;
        }
        let first = run_end(t, i + 3, is_base64url);
        if first - (i + 3) < 4 || t.get(first) != Some(&b'.') {
            return false;
        }
        let second = run_end(t, first + 1, is_base64url);
        t.get(second) == Some(&b'.')
    })
}

/// `hasLongBase64url`: a run of 86 or more `[A-Za-z0-9_-]` holding an
/// upper-case letter, a lower-case letter and a digit.
fn has_long_base64url(t: &[u8]) -> bool {
    let mut i = 0;
    while i < t.len() {
        let end = run_end(t, i, is_base64url);
        let run = &t[i..end];
        if run.len() >= 86
            && run.iter().any(u8::is_ascii_uppercase)
            && run.iter().any(u8::is_ascii_lowercase)
            && run.iter().any(u8::is_ascii_digit)
        {
            return true;
        }
        i = end.max(i + 1);
    }
    false
}

/// The checker's `BEARER_AUTH_PARAMS`.
const BEARER_AUTH_PARAMS: [&str; 6] = [
    "realm",
    "scope",
    "error",
    "error_description",
    "error_uri",
    "resource_metadata",
];

/// `hasBearerCredential` (see the checker): an `Authorization` field whose
/// Bearer value is not exactly [`REDACTED`] (in a joined form: does not
/// start with it), or a quoted one continued by an escape; or a Bearer
/// token elsewhere.
fn has_bearer_credential(t: &[u8], joined: bool) -> bool {
    let mut from = 0;
    while let Some(found) = (from..t.len()).find_map(|i| authorization_at(t, i)) {
        let value = &t[found.value.0..found.value.1];
        let bad = if joined {
            !value.starts_with(REDACTED.as_bytes())
        } else {
            value != REDACTED.as_bytes()
        };
        if bad {
            return true;
        }
        let rest = &t[found.end..];
        if let Some(quote) = found.quote
            && rest.first() == Some(&b'\\')
            && !rest.starts_with(&t[quote.0..quote.1])
        {
            return true;
        }
        from = found.end.max(found.start + 1);
    }
    let mut last = 0;
    while let Some((at, token, equals, end)) = (last..t.len()).find_map(|i| bearer_token_at(t, i)) {
        last = at + "bearer".len();
        let name = &t[token.0..token.1];
        let padding = equals.1 - equals.0;
        let rest = &t[end..];
        let auth_param = BEARER_AUTH_PARAMS
            .iter()
            .any(|param| name.eq_ignore_ascii_case(param.as_bytes()))
            && ((padding == 0 && t[run_end(t, end, is_blank)..].first() == Some(&b'='))
                || (padding == 1
                    && (rest.starts_with(b"\"")
                        || rest.starts_with(b"\\\"")
                        || rest.first().is_some_and(|&b| {
                            b.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(&b)
                        }))));
        if auth_param {
            continue;
        }
        let mut value = &t[token.0..equals.1];
        while let [rest @ .., b'.' | b'-'] = value {
            value = rest;
        }
        if value
            .iter()
            .any(|b| b.is_ascii_digit() || b"_~+/=".contains(b))
            || value.len() >= 16
        {
            return true;
        }
    }
    false
}

/// One match of the checker's `AUTHORIZATION_BEARER`.
struct Authorization {
    start: usize,
    /// The captured quote (`"`, `'`, `\"` or `\'`) before `Bearer`.
    quote: Option<(usize, usize)>,
    value: (usize, usize),
    end: usize,
}

/// `AUTHORIZATION_BEARER` matched at `i`: `\b`, `Proxy-` (optional) and
/// `Authorization` in any case, `\`?, a quote?, blanks, `:` or `=`, blanks,
/// `\`? and a quote (optional, captured), `Bearer` in any case and `\b`,
/// blanks, then the value: bytes other than a blank, a line feed, `"`,
/// `'`, `,`, `;` and `\`, or a `\` not followed by `n`, `r`, `t`, `"` or
/// `'`. The optional parts are tried greedily first, as the regex does.
fn authorization_at(t: &[u8], i: usize) -> Option<Authorization> {
    if !boundary_before(t, i) {
        return None;
    }
    let name_end = if at_ignore_case(t, i, b"proxy-authorization") {
        i + "proxy-authorization".len()
    } else if at_ignore_case(t, i, b"authorization") {
        i + "authorization".len()
    } else {
        return None;
    };
    let is_quote = |b: u8| b == b'"' || b == b'\'';
    for backslash in [true, false] {
        for quoted in [true, false] {
            let mut k = name_end;
            if backslash {
                if t.get(k) != Some(&b'\\') {
                    continue;
                }
                k += 1;
            }
            if quoted {
                if !t.get(k).copied().is_some_and(is_quote) {
                    continue;
                }
                k += 1;
            }
            k = run_end(t, k, is_blank);
            if !matches!(t.get(k), Some(b':' | b'=')) {
                continue;
            }
            k = run_end(t, k + 1, is_blank);
            let mut groups = Vec::new();
            if t.get(k) == Some(&b'\\') && t.get(k + 1).copied().is_some_and(is_quote) {
                groups.push(Some((k, k + 2)));
            }
            if t.get(k).copied().is_some_and(is_quote) {
                groups.push(Some((k, k + 1)));
            }
            groups.push(None);
            for quote in groups {
                let at = quote.map_or(k, |(_, end)| end);
                if !at_ignore_case(t, at, b"bearer") || !boundary_after(t, at + "bearer".len()) {
                    continue;
                }
                let value_start = run_end(t, at + "bearer".len(), is_blank);
                let mut end = value_start;
                while end < t.len() {
                    let byte = t[end];
                    let plain = !is_blank(byte) && !b"\n\"',;\\".contains(&byte);
                    let escape = byte == b'\\'
                        && !t.get(end + 1).is_some_and(|next| b"nrt\"'".contains(next));
                    if !(plain || escape) {
                        break;
                    }
                    end += 1;
                }
                return Some(Authorization {
                    start: i,
                    quote,
                    value: (value_start, end),
                    end,
                });
            }
        }
    }
    None
}

/// `BEARER_TOKEN` (`\bbearer`, blanks, `[A-Za-z0-9._~+/-]+`, `=*`, any
/// case) matched at `i`: the match's start, the token and the padding,
/// and its end.
#[allow(clippy::type_complexity)]
fn bearer_token_at(t: &[u8], i: usize) -> Option<(usize, (usize, usize), (usize, usize), usize)> {
    if !(at_ignore_case(t, i, b"bearer") && boundary_before(t, i)) {
        return None;
    }
    let blanks_end = run_end(t, i + "bearer".len(), is_blank);
    if blanks_end == i + "bearer".len() {
        return None;
    }
    let token_end = run_end(t, blanks_end, |b| {
        b.is_ascii_alphanumeric() || b"._~+/-".contains(&b)
    });
    if token_end == blanks_end {
        return None;
    }
    let equals_end = run_end(t, token_end, |b| b == b'=');
    Some((
        i,
        (blanks_end, token_end),
        (token_end, equals_end),
        equals_end,
    ))
}

/// `\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}` at `i`.
fn date_time_at(t: &[u8], i: usize) -> bool {
    boundary_before(t, i)
        && digits_at(t, i, 4)
        && t.get(i + 4) == Some(&b'-')
        && digits_at(t, i + 5, 2)
        && t.get(i + 7) == Some(&b'-')
        && digits_at(t, i + 8, 2)
        && matches!(t.get(i + 10), Some(b'T' | b' '))
        && digits_at(t, i + 11, 2)
        && t.get(i + 13) == Some(&b':')
        && digits_at(t, i + 14, 2)
}

/// `\b(?:Mon|...|Sun), \d{1,2} (?:Jan|...|Dec) \d{4}\b` at `i`.
fn http_date_at(t: &[u8], i: usize) -> bool {
    const DAYS: [&[u8]; 7] = [b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat", b"Sun"];
    const MONTHS: [&[u8]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    if !boundary_before(t, i) || !DAYS.iter().any(|day| t[i..].starts_with(day)) {
        return false;
    }
    if !t[i + 3..].starts_with(b", ") {
        return false;
    }
    let day = i + 5;
    [2, 1].into_iter().any(|n| {
        let k = day + n;
        digits_at(t, day, n)
            && t.get(k) == Some(&b' ')
            && MONTHS.iter().any(|month| t[k + 1..].starts_with(month))
            && t.get(k + 4) == Some(&b' ')
            && digits_at(t, k + 5, 4)
            && boundary_after(t, k + 9)
    })
}

/// `\b\d{1,2}:\d{2}:\d{2}\b` at `i`.
fn time_of_day_at(t: &[u8], i: usize) -> bool {
    if !boundary_before(t, i) {
        return false;
    }
    let hours = if digits_at(t, i, 2) && t.get(i + 2) == Some(&b':') {
        2
    } else if digits_at(t, i, 1) && t.get(i + 1) == Some(&b':') {
        1
    } else {
        return false;
    };
    let k = i + hours;
    t.get(k) == Some(&b':')
        && digits_at(t, k + 1, 2)
        && t.get(k + 3) == Some(&b':')
        && digits_at(t, k + 4, 2)
        && boundary_after(t, k + 6)
}

/// `hasUnixTime`: a number of exactly 13 or 10 digits, not after `[\w.-]`
/// and not before `[\w-]` or `.` and a digit, whose value in seconds is
/// from 1000000000 (13 digits: milliseconds) to 9999999999.999.
fn has_unix_time(t: &[u8]) -> bool {
    let clear_after = |k: usize| match t.get(k) {
        None => true,
        Some(&b) if is_word(b) || b == b'-' => false,
        Some(b'.') => !t.get(k + 1).is_some_and(u8::is_ascii_digit),
        Some(_) => true,
    };
    let mut i = 0;
    while i < t.len() {
        let clear_before = i == 0 || !(is_word(t[i - 1]) || t[i - 1] == b'.' || t[i - 1] == b'-');
        if clear_before {
            for n in [13, 10] {
                if digits_at(t, i, n) && clear_after(i + n) {
                    let value: u64 = std::str::from_utf8(&t[i..i + n]).unwrap().parse().unwrap();
                    let floor = if n == 13 {
                        1_000_000_000_000
                    } else {
                        1_000_000_000
                    };
                    if value >= floor {
                        return true;
                    }
                    i += n - 1;
                    break;
                }
            }
        }
        i += 1;
    }
    false
}

/// `forms` and each one's printed form ([`printable`]), as the checker's
/// `valueForms` (`secretVariants(value)`, each as given and as printed):
/// a value holding a TAB or an ESC also shows as `<U+0009>` or
/// `<U+001B>`, which is printable ASCII and so passes the emitter.
fn printed_forms(forms: Vec<String>) -> Vec<String> {
    let mut all: BTreeSet<String> = forms.iter().map(|form| printable(form)).collect();
    all.extend(forms);
    all.into_iter().collect()
}

/// `text` as the checker's `printableName` prints a name, each unsafe
/// character as `<U+XXXX>` (upper-case hex, at least four digits). The
/// checker replaces its `CONTROL` class and the line feed; this replaces
/// every character that is not printable ASCII, a superset: on printable
/// ASCII text (all the emitter and the format check let through) the two
/// give the same form whenever the checker's form is printable ASCII, and
/// otherwise this one only adds a form (`<U+00E9>` for an `é`), so the
/// mirror refuses at least what the checker refuses. A Unicode property
/// table (`Cf`, `Default_Ignorable_Code_Point`) is not needed for that.
fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if (' '..='~').contains(&ch) {
            out.push(ch);
        } else {
            out.push_str(&format!("<U+{:04X}>", u32::from(ch)));
        }
    }
    out
}

/// `secretVariants`: the value, JSON-escaped, and for an even-length hex
/// value its bytes in either case, base64 (padded and not) and base64url;
/// and `pemVariants` for each PEM block.
fn variants(value: &str) -> Vec<String> {
    let mut forms = BTreeSet::from([value.to_owned(), json_escaped(value)]);
    if !value.is_empty()
        && value.len().is_multiple_of(2)
        && value.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let bytes = unhex(value);
        let b64 = base64(&bytes, STANDARD, true);
        forms.extend([
            value.to_ascii_lowercase(),
            value.to_ascii_uppercase(),
            b64.trim_end_matches('=').to_owned(),
            b64,
            base64(&bytes, URL_SAFE, false),
        ]);
    }
    forms.extend(pem_variants(value));
    forms.into_iter().collect()
}

/// The length of the hex windows of [`fragment_forms`]: 32 digits, 128
/// bits, a quarter of an Ed25519 signature or half a seed.
const HEX_WINDOW: usize = 32;

/// The length of the base64 and base64url windows of [`fragment_forms`]:
/// 21 characters, 126 bits, the characters a 16-byte piece encoded alone
/// shares with the encoding of the value's bytes from the piece's offset
/// modulo 3 (its 22nd character also holds the next byte's bits, or none).
const BASE64_WINDOW: usize = 21;

/// The length of the decimal runs of [`fragment_forms`]: 16 bytes, a
/// quarter of an Ed25519 signature or half a seed.
const DECIMAL_RUN: usize = 16;

/// The longest hex value [`fragment_forms`] takes windows of: 256 digits
/// (128 bytes, twice an Ed25519 signature), so that a value has a bounded
/// number of forms. A longer value is no seed or signature. A value of more
/// than half as many bytes has no decimal runs either.
const MAX_WINDOWED_HEX: usize = 256;

/// The forms [`Secrets::add`] registers on top of the checker's
/// ([`variants`]), which the Node checker does not have (the module docs):
///
/// - the value's bytes (those it encodes when it is an even-length hex
///   value, else its own) in decimal as Rust's `Debug` prints a byte array,
///   a byte slice or a `Vec<u8>` (`[81, 81, ...]`), and that list without
///   its brackets (in prose, or as the start of a longer array); and, when
///   there are [`DECIMAL_RUN`] to `MAX_WINDOWED_HEX / 2` bytes, every run of
///   [`DECIMAL_RUN`] of them as a list without brackets (half a seed printed
///   as `{:?}` of its slice);
/// - for an even-length hex value of at most [`MAX_WINDOWED_HEX`] digits,
///   every window of [`HEX_WINDOW`] digits of it in either case, and every
///   window of [`BASE64_WINDOW`] characters of its bytes from offset 0, 1
///   and 2 in base64 (padded; the windows of the unpadded form are among
///   them) and base64url: a half or a quarter of a signature, or a half of
///   a seed, printed on its own, as a piece of the whole value's encoding
///   or encoded alone (a piece from offset `k` encoded alone shares its
///   first [`BASE64_WINDOW`] characters, for 16 bytes, with the encoding
///   from offset `k % 3`). A value shorter than a window has none (no hex
///   value of 8 to 31 characters has a window), and one of exactly a hex
///   window's length has itself, already a form.
///
/// A value that is not hex (a token, a password, a path, a PEM block) has
/// no windows: its windows would be text a transcript may hold (the header
/// of a JWT, the ASN.1 header and algorithm identifier that every PEM key
/// of one type shares with its certificate and public key).
fn fragment_forms(value: &str) -> Vec<String> {
    let hex = value.len().is_multiple_of(2) && value.bytes().all(|b| b.is_ascii_hexdigit());
    let bytes = if hex {
        unhex(value)
    } else {
        value.as_bytes().to_vec()
    };
    let decimals: Vec<String> = bytes
        .iter()
        .map(|&b| super::runner::decimal(u64::from(b)))
        .collect();
    let list = decimals.join(", ");
    let mut forms = vec![format!("[{list}]")];
    if list.len() >= MIN_SECRET_LENGTH {
        forms.push(list);
    }
    if bytes.len() <= MAX_WINDOWED_HEX / 2 {
        forms.extend(decimals.windows(DECIMAL_RUN).map(|run| run.join(", ")));
    }
    if hex && value.len() <= MAX_WINDOWED_HEX {
        let mut texts = vec![
            (value.to_ascii_lowercase(), HEX_WINDOW),
            (value.to_ascii_uppercase(), HEX_WINDOW),
        ];
        for offset in 0..bytes.len().min(3) {
            texts.push((base64(&bytes[offset..], STANDARD, true), BASE64_WINDOW));
            texts.push((base64(&bytes[offset..], URL_SAFE, false), BASE64_WINDOW));
        }
        for (text, size) in texts {
            forms.extend(
                text.as_bytes()
                    .windows(size)
                    .map(|window| String::from_utf8_lossy(window).into_owned()),
            );
        }
    }
    forms
}

fn json_escaped(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

/// `pemVariants`: for each PEM block's body (from a BEGIN line to the next
/// END line), each body line, the lines joined and, when that is strict
/// base64, its DER bytes in hex of either case and base64url; forms
/// shorter than [`MIN_SECRET_LENGTH`] left out.
fn pem_variants(value: &str) -> Vec<String> {
    let mut forms = Vec::new();
    let mut add = |form: String| {
        if form.len() >= MIN_SECRET_LENGTH {
            forms.push(form);
        }
    };
    let mut rest = value;
    while let Some(begin) = rest.find("-----BEGIN ") {
        let after = &rest[begin + "-----BEGIN ".len()..];
        let Some(label_end) = after.find(['\r', '\n', '-']) else {
            break;
        };
        if !after[label_end..].starts_with("-----") {
            rest = &rest[begin + 1..];
            continue;
        }
        let body_and_rest = &after[label_end + "-----".len()..];
        let Some(end) = body_and_rest.find("-----END ") else {
            break;
        };
        let body = &body_and_rest[..end];
        let lines: Vec<&str> = body
            .split("\\r\\n")
            .flat_map(|part| part.split("\\n"))
            .flat_map(|part| part.split('\n'))
            .map(str::trim)
            .filter(|line| is_pem_body_line(line))
            .collect();
        for line in &lines {
            add((*line).to_owned());
        }
        let joined = lines.concat();
        if let Some(der) = strict_base64_decode(&joined) {
            let hex = hex_lower(&der);
            add(hex.to_ascii_uppercase());
            add(hex);
            add(base64(&der, URL_SAFE, false));
        }
        add(joined);
        let after_end = &body_and_rest[end + "-----END ".len()..];
        rest = match after_end.find("-----") {
            Some(close) => &after_end[close + "-----".len()..],
            None => "",
        };
    }
    forms
}

/// `PEM_BODY_LINE`: `^[A-Za-z0-9+/]+={0,2}$`.
fn is_pem_body_line(line: &str) -> bool {
    let body = line.trim_end_matches('=');
    line.len() - body.len() <= 2
        && !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64(bytes: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (k, &b)| acc | (u32::from(b) << (16 - 8 * k)));
        for k in 0..=chunk.len() {
            out.push(char::from(alphabet[((n >> (18 - 6 * k)) & 0x3f) as usize]));
        }
        if pad {
            for _ in chunk.len()..3 {
                out.push('=');
            }
        }
    }
    out
}

/// `STRICT_BASE64` and its bytes, or `None`.
fn strict_base64_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let body = text.trim_end_matches('=');
    let padding = text.len() - body.len();
    if padding > 2 {
        return None;
    }
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Vec::new();
    for byte in body.bytes() {
        let value = u32::try_from(STANDARD.iter().position(|&b| b == byte)?).unwrap();
        bits = (bits << 6) | value;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(u8::try_from((bits >> count) & 0xff).unwrap());
        }
    }
    Some(out)
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0xf)]));
    }
    out
}

/// The checker's declarations this mirror was written from, each with the
/// FNV-1a (64-bit) digest of its source text: from its first line to its
/// closing line (`}`, `];` or `);` at the start of a line), or that line
/// alone when it ends in `;`, joined with line feeds.
const PINNED: [(&str, u64); 42] = [
    ("MIN_SECRET_LENGTH", 0xdb3b_3839_bf6d_f616),
    ("MULTILINE_TYPES", 0x872c_564d_3d8d_a1c1),
    ("SECRET_RULES", 0xaede_86de_bb35_f50b),
    ("TIMESTAMP_RULES", 0x68ce_f2b6_8fe3_b915),
    ("UNIX_MIN_S", 0xadae_095e_e822_e8f1),
    ("UNIX_MAX_S", 0x448b_8563_dff7_e2a4),
    ("hasUnixTime", 0x3b32_81e9_bc69_0fd9),
    ("REDACTED", 0x8263_9a81_03d2_1542),
    ("BEARER_AUTH_PARAMS", 0xce7f_d43f_6d56_8c22),
    ("BLANK_CHARS", 0x7bba_a85d_7f43_1c3a),
    ("BLANK", 0xab3e_a591_1d8a_09c6),
    ("AUTHORIZATION_BEARER", 0x9815_419e_3f4b_943e),
    ("BEARER_TOKEN", 0x9386_1b43_c780_c838),
    ("AUTH_PARAM_EQUALS", 0x7f22_5af0_f6f2_e8cb),
    ("hasBearerCredential", 0xf9df_b8c2_63b8_7b01),
    ("hasLongBase64url", 0xd682_7ab7_abbe_6584),
    ("secretVariants", 0xe36f_2236_c785_b642),
    ("PEM_BEGIN", 0xb375_18c2_cfee_da01),
    ("PEM_END", 0x8ea7_70ba_7a93_b5c9),
    ("PEM_BODY_LINE", 0xf961_ce46_f8fd_054e),
    ("STRICT_BASE64", 0x8f12_ef20_fa20_a808),
    ("pemBodies", 0x4ac0_a89c_bd17_a326),
    ("pemVariants", 0x71aa_2089_c338_b9c6),
    ("SECRET_KEYS", 0xab51_2606_29e2_5909),
    ("recordWindows", 0x28e5_d72c_feb3_1811),
    ("unindented", 0x095c_9432_0763_e6bc),
    ("checkRecordForms", 0x7bd4_5253_23df_3f38),
    ("checkGroups", 0x38e4_ce01_d416_0f03),
    ("MAX_COLUMNS", 0xb56d_c781_4ea5_c2a1),
    ("MAX_CHAPTER_CHARS", 0x3917_28e7_4b6d_4e44),
    ("MAX_RECORD_BYTES", 0x5ebf_0905_9b69_8a12),
    ("hits", 0x4096_985c_b0db_3576),
    ("scanJson", 0x3ab6_3daf_3032_b20a),
    ("secretsFromFile", 0x9488_21c5_84b0_6d2c),
    ("CONTROL", 0x20d4_9984_32c4_5c6d),
    ("NAME_UNSAFE", 0x0d28_37d0_c3a9_a38e),
    ("describeChar", 0x6a44_e38b_e522_02fd),
    ("printableName", 0x0fee_3dd7_3d5a_d4ce),
    ("valueForms", 0xc618_8b57_86fe_bb5f),
    ("rulesFor", 0x95b0_c402_0798_05bc),
    ("nameMatchesSecret", 0x9363_0ddb_8da0_61d9),
    ("printedMatchesSecret", 0xd991_3d5a_c9a2_b17d),
];

fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// The source text of the top-level declaration `name` in `source`.
fn declaration<'a>(source: &'a str, name: &str) -> Option<Vec<&'a str>> {
    let starts = [
        format!("export const {name} "),
        format!("const {name} "),
        format!("export function {name}("),
        format!("function {name}("),
    ];
    let mut lines = source.lines();
    let first = lines.find(|line| starts.iter().any(|start| line.starts_with(start.as_str())))?;
    let mut text = vec![first];
    if first.ends_with(';') {
        return Some(text);
    }
    for line in lines {
        text.push(line);
        if matches!(line, "}" | "];" | ");") {
            return Some(text);
        }
    }
    None
}

/// The mirror's pin (the module docs): the declarations of
/// `scripts/demo/transcript.mjs` it was written from are unchanged.
#[test]
fn the_mirror_pins_the_checker_rules() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../scripts/demo/transcript.mjs");
    let source = fs::read_to_string(path).unwrap();
    let mut changed = Vec::new();
    for (name, digest) in PINNED {
        let Some(text) = declaration(&source, name) else {
            changed.push(format!("{name}: not found"));
            continue;
        };
        let found = fnv1a(text.join("\n").as_bytes());
        if found != digest {
            changed.push(format!(
                "{name}: digest {found:#018x}, pinned {digest:#018x}"
            ));
        }
    }
    assert!(
        changed.is_empty(),
        "the source text of a declaration of scripts/demo/transcript.mjs that \
         tests/demo/redaction.rs or tests/demo/runner.rs mirrors changed (any change counts, a \
         re-indent too): review the mirror against it, change the mirror if the meaning \
         changed, then update its digest in PINNED:\n{}",
        changed.join("\n")
    );
}

/// D6 of the review of #260: the runner's limits have the checker's
/// values (read from its source, beside the digest pin of their lines).
#[test]
fn the_limits_are_the_checkers() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../scripts/demo/transcript.mjs");
    let source = fs::read_to_string(path).unwrap();
    for (name, value) in [
        ("MAX_COLUMNS", super::runner::MAX_COLUMNS),
        ("MAX_CHAPTER_CHARS", super::runner::MAX_CHAPTER_CHARS),
        ("MAX_RECORD_BYTES", super::runner::MAX_RECORD_BYTES),
        ("MIN_SECRET_LENGTH", MIN_SECRET_LENGTH),
    ] {
        let line = declaration(&source, name).unwrap()[0];
        let found = line
            .rsplit_once(" = ")
            .and_then(|(_, rest)| rest.strip_suffix(';'))
            .unwrap_or_else(|| panic!("{name}: not a number declaration"));
        assert!(
            found == super::runner::decimal(value as u64),
            "{name}: {found} in the checker, {} here",
            super::runner::decimal(value as u64)
        );
    }
}

#[cfg(test)]
fn record(step: u64, kind: Kind, text: &str) -> Record {
    Record {
        step,
        kind,
        text: text.to_owned(),
    }
}

/// Each secret rule, on text built here (no shape is spelled out whole in
/// this file): what it refuses and what it lets through, as the checker's
/// README describes them.
#[test]
fn each_secret_rule_refuses_its_shape() {
    let jwt = format!("{}J{}.{}.{}", "ey", "hbGciOi", "eyJzdWIiOiJ4In0", "c2ln");
    let hex96 = "ab".repeat(48);
    let b64url86 = format!("{}{}", "Ab9_".repeat(21), "Zz");
    let cases: [(String, Option<&str>); 22] = [
        (
            format!("-----{} PRIVATE KEY-----", "BEGIN"),
            Some(PEM_BLOCK),
        ),
        ("-----BEGIN lowercase-----".into(), None),
        (format!("token {jwt}"), Some(JWT)),
        (format!("x{jwt}"), None),
        (format!("Authorization: Bearer {REDACTED}"), None),
        ("Authorization: Bearer abc".into(), Some(BEARER)),
        (format!("authorization: bearer {REDACTED}x"), Some(BEARER)),
        ("Authorization: Bearer ".into(), Some(BEARER)),
        (
            format!("{{\\\"Authorization\\\": \\\"Bearer {REDACTED}\\\"}}"),
            None,
        ),
        (
            format!("\"Authorization\": \"Bearer {REDACTED}\\nabc\""),
            Some(BEARER),
        ),
        (
            format!("Proxy-Authorization: Bearer {REDACTED}\\\\abc"),
            Some(BEARER),
        ),
        ("Bearer tokens are shown as their type".into(), None),
        ("WWW-Authenticate: Bearer realm=\"skyoauth\"".into(), None),
        ("Bearer error_description = \"expired\"".into(), None),
        ("Bearer a1b2c3d4=e5f6".into(), Some(BEARER)),
        ("Bearer abcdefghijklmnopq".into(), Some(BEARER)),
        ("Bearer abc123".into(), Some(BEARER)),
        (hex96.clone(), Some(HEX_RUN)),
        (hex96[..95].to_owned(), None),
        (b64url86.clone(), Some(BASE64URL_RUN)),
        (b64url86[..85].to_owned(), None),
        ("-".repeat(90), None),
    ];
    for (text, expected) in cases {
        let found = secret_shapes(&text, false);
        assert_eq!(
            found,
            expected.into_iter().collect::<Vec<_>>(),
            "case {:?}",
            text.get(..40).unwrap_or(&text)
        );
    }
}

#[test]
fn each_timestamp_rule_refuses_its_shape() {
    let cases: [(&str, Option<&str>); 11] = [
        ("at 2026-11-27T10:00", Some(DATE_TIME)),
        ("on 2026-11-27", None),
        ("Fri, 27 Nov 2026 10", Some(HTTP_DATE)),
        ("Fri, 7 Nov 2026", Some(HTTP_DATE)),
        ("at 9:05:01 sharp", Some(TIME_OF_DAY)),
        ("ratio 123:45:67", None),
        ("unix 1790000000", Some(UNIX_TIME)),
        ("ms 1790000000000.", Some(UNIX_TIME)),
        ("small 0999999999", None),
        ("id ten_1790000000", None),
        ("version 1790000000.1", None),
    ];
    for (line, expected) in cases {
        assert_eq!(
            timestamp_shapes(line),
            expected.into_iter().collect::<Vec<_>>(),
            "{line}"
        );
    }
}

/// A registered value is refused as given and in its variants, alone, with
/// its line feeds removed and split over two records; the label is
/// reported, never the value.
#[test]
fn a_registered_value_is_refused_in_every_form() {
    let mut secrets = Secrets::new();
    let seed = "0123456789abcdef0123456789abcdef";
    secrets.add("a test seed", seed);
    let variants = variants(seed);
    for form in [
        seed.to_owned(),
        seed.to_ascii_uppercase(),
        base64(&unhex(seed), STANDARD, true),
        base64(&unhex(seed), URL_SAFE, false),
    ] {
        assert!(variants.contains(&form));
        let records = [
            record(0, Kind::Chapter, "M1a-99: a test"),
            record(1, Kind::Output, &format!("seed: {form}")),
        ];
        let problems = check(&records, &[], &secrets);
        assert_eq!(problems, ["step 1: the value of a test seed"]);
        assert!(problems.iter().all(|problem| !problem.contains(&form)));
    }
    let (head, tail) = seed.split_at(10);
    let split = [
        record(0, Kind::Chapter, "M1a-99: a test"),
        record(1, Kind::Output, &format!("seed: {head}\n{tail}")),
        record(2, Kind::Note, head),
        record(3, Kind::Output, tail),
    ];
    assert_eq!(
        check(&split, &[], &secrets),
        [
            "step 1: the value of a test seed",
            "steps 2 to 3: the value of a test seed across the records",
        ]
    );
}

/// The forms [`check`] built before the unindented one: each text, with
/// its line feeds removed and replaced by spaces, and, for several texts,
/// those joined directly and with a space.
#[cfg(test)]
fn older_forms(texts: &[&str]) -> Vec<String> {
    let mut forms: Vec<String> = texts
        .iter()
        .flat_map(|t| [(*t).to_owned(), t.replace('\n', ""), t.replace('\n', " ")])
        .collect();
    if texts.len() > 1 {
        forms.push(texts.iter().map(|t| t.replace('\n', "")).collect());
        forms.push(
            texts
                .iter()
                .map(|t| t.replace('\n', " "))
                .collect::<Vec<_>>()
                .join(" "),
        );
    }
    forms
}

/// The indentation of a continuation line, as the journeys print a reply.
#[cfg(test)]
const INDENT: &str = "          ";

/// No secret shape in any of the [`older_forms`] of `texts`.
#[cfg(test)]
fn missed_before(texts: &[&str]) -> bool {
    older_forms(texts)
        .iter()
        .all(|form| secret_shapes(form, true).is_empty())
}

/// `texts` as `output` records after a chapter (step 0), from step 1.
#[cfg(test)]
fn after_a_chapter(texts: &[&str]) -> Vec<Record> {
    let mut records = vec![record(0, Kind::Chapter, "M1a-99: a test")];
    for (step, text) in (1..).zip(texts) {
        records.push(record(step, Kind::Output, text));
    }
    records
}

/// The unindented form (the checker's `unindented`): a signature printed
/// over an indented continuation line, in hex or base64url, is refused in
/// one record, where the older forms miss it (the indentation still splits
/// the run there).
#[test]
fn an_indented_signature_is_refused_in_one_record() {
    let sig = "0123456789abcdef".repeat(8);
    let one = format!("signature: {}\n{INDENT}{}", &sig[..64], &sig[64..]);
    assert!(missed_before(&[&one]));
    assert_eq!(
        check(&after_a_chapter(&[&one]), &[], &Secrets::new()),
        [format!("step 1: {HEX_RUN}")]
    );
    let b64url = format!("{}{}", "Ab9_".repeat(21), "Zz");
    let wrapped = format!("sig:\n{INDENT}{}\n{INDENT}{}", &b64url[..43], &b64url[43..]);
    assert!(missed_before(&[&wrapped]));
    assert_eq!(
        check(&after_a_chapter(&[&wrapped]), &[], &Secrets::new()),
        [format!("step 1: {BASE64URL_RUN}")]
    );
}

/// The unindented form of a window: a signature split over two adjacent
/// records, either of them holding the indented line, and over a run of
/// three `output` and `note` records, is refused across the records; no
/// record alone and no older form holds it.
#[test]
fn an_indented_signature_is_refused_across_records() {
    let sig = "0123456789abcdef".repeat(8);
    for (first, second) in [
        (
            format!("sig: {}", &sig[..48]),
            format!("{}\n{INDENT}{}", &sig[48..80], &sig[80..]),
        ),
        (
            format!("sig: {}\n{INDENT}{}", &sig[..40], &sig[40..80]),
            sig[80..].to_owned(),
        ),
    ] {
        assert!(missed_before(&[&first, &second]), "{first:?} {second:?}");
        for alone in [&first, &second] {
            assert!(check(&after_a_chapter(&[alone]), &[], &Secrets::new()).is_empty());
        }
        assert_eq!(
            check(&after_a_chapter(&[&first, &second]), &[], &Secrets::new()),
            [format!("steps 1 to 2: {HEX_RUN} across the records")]
        );
    }
    let three = [
        format!("sig: {}", &sig[..40]),
        format!("{}\n{INDENT}{}", &sig[40..70], &sig[70..90]),
        sig[90..].to_owned(),
    ];
    assert!(missed_before(&[&three[0], &three[1], &three[2]]));
    let records = [
        record(0, Kind::Command, "x"),
        record(1, Kind::Output, &three[0]),
        record(2, Kind::Note, &three[1]),
        record(3, Kind::Output, &three[2]),
    ];
    assert_eq!(
        check(&records, &[], &Secrets::new()),
        [format!("steps 1 to 3: {HEX_RUN} across the records")]
    );
}

/// The mirror has no allow marker (the emitter writes none): two 64-digit
/// public keys on adjacent indented lines are refused as one signature,
/// as the checker refuses them without `"allow":"hex-across-lines"`.
#[test]
fn two_keys_on_indented_lines_are_refused_without_a_marker() {
    let keys = format!(
        "public keys:\n{INDENT}{}\n{INDENT}{}",
        "0123456789abcdef".repeat(4),
        "fedcba9876543210".repeat(4)
    );
    assert!(missed_before(&[&keys]));
    assert_eq!(
        check(&after_a_chapter(&[&keys]), &[], &Secrets::new()),
        [format!("step 1: {HEX_RUN}")]
    );
}

/// Only the spaces after a line feed are removed: unrelated values that
/// other spaces separate (on one line, after a label, or a record's own
/// leading spaces) pass, and the timestamp rules still apply per line.
#[test]
fn unrelated_values_on_indented_lines_pass() {
    let (a, b) = ("0123456789abcdef".repeat(3), "fedcba9876543210".repeat(3));
    let b64url = format!("{}{}", "Ab9_".repeat(21), "Zz");
    for texts in [
        vec![format!("digests:\n{INDENT}{a} {b}")],
        vec![format!("digests:\n{INDENT}{a}   {b}\n{INDENT}done")],
        vec![format!("digests:\n{INDENT}first {a}\n{INDENT}second {b}")],
        vec![format!("first: {a}"), format!("{INDENT}{b}")],
        vec![
            format!("first:\n{INDENT}{a}"),
            format!("{INDENT}{b}\n{INDENT}end"),
        ],
        vec![format!("ids:\n{INDENT}{} {}", &b64url[..50], &b64url[36..])],
        vec![format!("ends 10:15\n{INDENT}:00 later")],
    ] {
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        assert_eq!(
            check(&after_a_chapter(&texts), &[], &Secrets::new()),
            Vec::<String>::new(),
            "{texts:?}"
        );
    }
}

/// A registered value (a `--secret-file` or `--secret-env` value to the
/// checker) wrapped over an indented line is refused, in one record and
/// split over two.
#[test]
fn a_registered_value_over_an_indented_line_is_refused() {
    let mut secrets = Secrets::new();
    let seed = "0123456789abcdef0123456789abcdef";
    secrets.add("a test seed", seed);
    let wrapped = format!("seed: {}\n{INDENT}{}", &seed[..16], &seed[16..]);
    assert!(older_forms(&[&wrapped]).iter().all(|f| !f.contains(seed)));
    assert_eq!(
        check(&after_a_chapter(&[&wrapped]), &[], &secrets),
        ["step 1: the value of a test seed"]
    );
    let split = [
        format!("seed: {}", &seed[..10]),
        format!("{}\n{INDENT}{}", &seed[10..20], &seed[20..]),
    ];
    assert!(
        older_forms(&[&split[0], &split[1]])
            .iter()
            .all(|f| !f.contains(seed))
    );
    assert_eq!(
        check(&after_a_chapter(&[&split[0], &split[1]]), &[], &secrets),
        ["steps 1 to 2: the value of a test seed across the records"]
    );
}

/// A 64-byte value shaped like an Ed25519 signature, built here: its bytes
/// are no key's and no signature's, and no two of its windows are equal.
#[cfg(test)]
fn sample_signature() -> String {
    let bytes: Vec<u8> = (0u8..64)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    hex_lower(&bytes)
}

/// The label of the committed recovery seed.
#[cfg(test)]
const RECOVERY_SEED: &str = "recovery.test-key.json keys[0].seed";

/// The committed recovery seed (64 lower-case hex digits), read from its
/// file.
#[cfg(test)]
fn recovery_seed() -> String {
    let fixture: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/conformance/fixtures/_recovery/recovery.test-key.json"
        ))
        .unwrap(),
    )
    .unwrap();
    fixture["keys"][0]["seed"].as_str().unwrap().to_owned()
}

/// What a journey registers: every committed test key, and the sample
/// signature as `the signature`.
#[cfg(test)]
fn journey_secrets() -> Secrets {
    let mut secrets = Secrets::new();
    secrets.add_test_keys();
    secrets.add("the signature", &sample_signature());
    secrets
}

/// The value as the checker's forms alone register it (`secretVariants`,
/// as [`Secrets::add`] did before the windows and the decimal bytes).
#[cfg(test)]
fn checker_forms_only(label: &str, value: &str) -> Secrets {
    Secrets {
        entries: vec![(label.to_owned(), printed_forms(variants(value)))],
        files: 0,
    }
}

/// Every 12-character piece of `value`, and of its bytes (those it encodes
/// when it is hex, else its own) in hex of either case, base64, base64url
/// and decimal: what a message must never hold.
#[cfg(test)]
fn pieces(value: &str) -> BTreeSet<String> {
    let bytes = if value.len().is_multiple_of(2) && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        unhex(value)
    } else {
        value.as_bytes().to_vec()
    };
    let decimal = format!("{bytes:?}");
    let mut pieces = BTreeSet::new();
    for form in [
        value.to_owned(),
        hex_lower(&bytes),
        hex_lower(&bytes).to_ascii_uppercase(),
        base64(&bytes, STANDARD, true),
        base64(&bytes, URL_SAFE, false),
        decimal,
    ] {
        let chars: Vec<char> = form.chars().collect();
        for piece in chars.windows(12) {
            pieces.insert(piece.iter().collect());
        }
    }
    pieces
}

/// Why `texts`, as `output` and `note` records after a chapter, are not
/// refused as `label`'s value alone with no fragment of `value` in a
/// message, or were refused before ([`checker_forms_only`]); `None` when
/// they are refused as they should be.
#[cfg(test)]
fn fragment_refusal(
    texts: &[String],
    secrets: &Secrets,
    label: &str,
    value: &str,
) -> Option<String> {
    let mut records = vec![record(0, Kind::Chapter, "M1a-99: a test")];
    for (step, text) in (1..).zip(texts) {
        let kind = if step % 2 == 1 {
            Kind::Output
        } else {
            Kind::Note
        };
        records.push(record(step, kind, text));
    }
    if !check(&records, &[], &checker_forms_only(label, value)).is_empty() {
        return Some("refused by the checker's forms alone: not a leak".into());
    }
    let problems = check(&records, &[], secrets);
    let pieces = pieces(value);
    if problems
        .iter()
        .any(|p| pieces.iter().any(|piece| p.contains(piece.as_str())))
    {
        return Some("a message holds a fragment of the value".into());
    }
    let expected = format!("the value of {label}");
    if problems.is_empty() || problems.iter().any(|p| !p.contains(&expected)) {
        return Some(format!("{problems:?}"));
    }
    None
}

/// Leak 1 of the review of the indented fragments: a 64-byte signature
/// printed as two labelled 64-digit halves and a 32-byte seed as two
/// labelled 32-digit halves (in hex of either case, in one record or two),
/// and each in base64 or base64url halves, are refused as the value's
/// label, with no fragment of it in a message: each half holds a window.
#[test]
fn a_value_printed_in_labelled_halves_is_refused() {
    let secrets = journey_secrets();
    let (sig, seed) = (sample_signature(), recovery_seed());
    let up = seed.to_ascii_uppercase();
    let seed64 = base64(&unhex(&seed), STANDARD, true);
    let sig64url = base64(&unhex(&sig), URL_SAFE, false);
    let cases: [(&str, &str, Vec<String>); 6] = [
        (
            "the signature",
            &sig,
            vec![format!(
                "signature, first half: {}\nsignature, second half: {}",
                &sig[..64],
                &sig[64..]
            )],
        ),
        (
            "the signature",
            &sig,
            vec![
                format!("signature, first half: {}", &sig[..64]),
                format!("signature, second half: {}", &sig[64..]),
            ],
        ),
        (
            RECOVERY_SEED,
            &seed,
            vec![format!(
                "seed_hi: {}\nseed_lo: {}",
                &seed[..32],
                &seed[32..]
            )],
        ),
        (
            RECOVERY_SEED,
            &seed,
            vec![
                format!("seed_hi: {}", &up[..32]),
                format!("seed_lo: {}", &up[32..]),
            ],
        ),
        (
            RECOVERY_SEED,
            &seed,
            vec![format!(
                "seed (base64), first half: {}\nsecond half: {}",
                &seed64[..22],
                &seed64[22..]
            )],
        ),
        (
            "the signature",
            &sig,
            vec![format!(
                "signature (base64url): {} and {}",
                &sig64url[..43],
                &sig64url[43..]
            )],
        ),
    ];
    let mut wrong = Vec::new();
    for (case, (label, value, texts)) in cases.iter().enumerate() {
        if let Some(why) = fragment_refusal(texts, &secrets, label, value) {
            wrong.push(format!("case {case}: {why}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Leak 2: a 64-byte signature printed as four 32-digit quarters on four
/// lines with prose between them, in one record and in four, is refused
/// as its label: each quarter is a window.
#[test]
fn a_value_printed_in_four_quarters_is_refused() {
    let secrets = journey_secrets();
    let sig = sample_signature();
    let quarters: Vec<&str> = (0..4).map(|q| &sig[32 * q..32 * (q + 1)]).collect();
    let one = format!(
        "the signature is long, so it is printed in parts:\npart 1 of 4: {}\n\
         (continued) part 2 of 4: {}\nthen part 3 of 4: {}\nand last, part 4 of 4: {}",
        quarters[0], quarters[1], quarters[2], quarters[3]
    );
    let four: Vec<String> = quarters
        .iter()
        .enumerate()
        .map(|(q, quarter)| format!("quarter {} of the signature: {quarter}", q + 1))
        .collect();
    let mut wrong = Vec::new();
    for (case, texts) in [vec![one], four].iter().enumerate() {
        if let Some(why) = fragment_refusal(texts, &secrets, "the signature", &sig) {
            wrong.push(format!("case {case}: {why}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Leak 3: a value's bytes printed in decimal as Rust's `Debug` prints a
/// byte array or a `Vec<u8>` (`[81, 81, ...]`), or that list without its
/// brackets in prose, are refused as its label: a committed seed, an
/// operator key's seed of one repeated byte, a signature, and values that
/// are not hex (their UTF-8 bytes), one of fewer than 16 bytes, which has
/// no 16-byte run.
#[test]
fn a_value_printed_as_decimal_bytes_is_refused() {
    let mut secrets = journey_secrets();
    let operator = hex_lower(&[0x51; 32]);
    secrets.add("an operator key's seed", &operator);
    let token = "golden-s3cr3t-0001-token";
    secrets.add("a test secret", token);
    let short = "pw-s3cr3t-12";
    secrets.add("a short secret", short);
    let (sig, seed) = (sample_signature(), recovery_seed());
    let listed = |bytes: &[u8]| format!("{bytes:?}");
    let bare = |bytes: &[u8]| {
        let list = listed(bytes);
        list[1..list.len() - 1].to_owned()
    };
    let seed_bytes: [u8; 32] = unhex(&seed).try_into().unwrap();
    let cases: [(&str, &str, String); 8] = [
        (RECOVERY_SEED, &seed, format!("seed: {seed_bytes:?}")),
        (
            "an operator key's seed",
            &operator,
            format!("SoftwareSigner {{ seed: {:?} }}", [0x51u8; 32]),
        ),
        (
            "an operator key's seed",
            &operator,
            format!("its bytes are {} in decimal", bare(&[0x51; 32])),
        ),
        (
            "the signature",
            &sig,
            format!("sig = {}", listed(&unhex(&sig))),
        ),
        (
            RECOVERY_SEED,
            &seed,
            format!(
                "seed||public key: {}, 1, 2, 3]",
                listed(&seed_bytes).trim_end_matches(']')
            ),
        ),
        (
            "a test secret",
            token,
            format!("body: {:?}", token.as_bytes().to_vec()),
        ),
        (
            "a short secret",
            short,
            format!("password: {:?}", short.as_bytes()),
        ),
        (
            "a short secret",
            short,
            format!("password bytes {} in decimal", bare(short.as_bytes())),
        ),
    ];
    let mut wrong = Vec::new();
    for (case, (label, value, text)) in cases.iter().enumerate() {
        if let Some(why) = fragment_refusal(std::slice::from_ref(text), &secrets, label, value) {
            wrong.push(format!("case {case}: {why}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Each `(label, value, texts)` case that [`fragment_refusal`] does not
/// refuse as it should, with the reason.
#[cfg(test)]
fn unrefused(secrets: &Secrets, cases: &[(&str, &str, Vec<String>)]) -> Vec<String> {
    cases
        .iter()
        .enumerate()
        .filter_map(|(case, (label, value, texts))| {
            fragment_refusal(texts, secrets, label, value).map(|why| format!("case {case}: {why}"))
        })
        .collect()
}

/// Item 1 of the review of the windows: a piece of a value's bytes encoded
/// alone in base64 (padded and not) or base64url is refused although its
/// text is mostly no piece of the whole value's encoding (base64 aligns
/// every three bytes, and the piece's last characters differ): a 16-byte
/// half of a seed, the 32-byte second half of a signature and each 16-byte
/// quarter of a signature (the first and the last are also pieces of the
/// whole encoding), each in its own record.
#[test]
fn a_piece_encoded_alone_is_refused() {
    let secrets = journey_secrets();
    let (sig, seed) = (sample_signature(), recovery_seed());
    let (sig_bytes, seed_bytes) = (unhex(&sig), unhex(&seed));
    let pieces: [(&str, &str, &[u8]); 7] = [
        (RECOVERY_SEED, &seed, &seed_bytes[..16]),
        (RECOVERY_SEED, &seed, &seed_bytes[16..]),
        ("the signature", &sig, &sig_bytes[32..]),
        ("the signature", &sig, &sig_bytes[..16]),
        ("the signature", &sig, &sig_bytes[16..32]),
        ("the signature", &sig, &sig_bytes[32..48]),
        ("the signature", &sig, &sig_bytes[48..]),
    ];
    let mut cases = Vec::new();
    for (label, value, piece) in pieces {
        let padded = base64(piece, STANDARD, true);
        for text in [
            padded.clone(),
            padded.trim_end_matches('=').to_owned(),
            base64(piece, URL_SAFE, false),
        ] {
            cases.push((label, value, vec![format!("a piece: {text}")]));
        }
    }
    let wrong = unrefused(&secrets, &cases);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A 64-byte value whose base64url has a `-` or `_` in every 21 characters
/// at any offset and of any piece encoded alone (two `0xff` bytes in every
/// eight: sixteen one bits hold a whole six-bit character), so that its
/// base64url pieces are no base64 text.
#[cfg(test)]
fn url_heavy_value() -> String {
    let bytes: Vec<u8> = (0u8..64)
        .map(|i| {
            if i % 8 < 2 {
                0xff
            } else {
                i.wrapping_mul(29).wrapping_add(5)
            }
        })
        .collect();
    hex_lower(&bytes)
}

/// The base64url windows are needed: a value's base64url pieces that hold
/// a `-` or `_` in every window (no base64 window can match them), from
/// the whole encoding and encoded alone, are refused.
#[test]
fn a_base64url_piece_with_url_characters_is_refused() {
    let mut secrets = journey_secrets();
    let value = url_heavy_value();
    secrets.add("a url-heavy value", &value);
    let bytes = unhex(&value);
    let url = base64(&bytes, URL_SAFE, false);
    let texts = [
        url[..21].to_owned(),
        url[30..52].to_owned(),
        url[url.len() - 23..].to_owned(),
        base64(&bytes[16..32], URL_SAFE, false),
        base64(&bytes[33..49], URL_SAFE, false),
        base64(&bytes[32..], URL_SAFE, false),
    ];
    let mut cases = Vec::new();
    for text in texts {
        let chars: Vec<char> = text.chars().collect();
        assert!(
            chars
                .windows(21)
                .all(|w| w.contains(&'-') || w.contains(&'_')),
            "{text}"
        );
        cases.push((
            "a url-heavy value",
            value.as_str(),
            vec![format!("piece: {text}")],
        ));
    }
    let wrong = unrefused(&secrets, &cases);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A hex value registered in upper case is refused in lower-case and
/// upper-case 32-digit pieces: the windows are taken of both cases.
#[test]
fn an_upper_case_hex_value_is_refused_in_either_case_pieces() {
    let mut secrets = journey_secrets();
    let value = url_heavy_value().to_ascii_uppercase();
    secrets.add("an upper-case value", &value);
    let lower = value.to_ascii_lowercase();
    let cases: Vec<(&str, &str, Vec<String>)> = [
        &lower[..32],
        &lower[40..72],
        &lower[96..],
        &value[..32],
        &value[96..],
    ]
    .into_iter()
    .map(|piece| {
        (
            "an upper-case value",
            value.as_str(),
            vec![format!("piece: {piece}")],
        )
    })
    .collect();
    let wrong = unrefused(&secrets, &cases);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Item 3: each piece is checked alone, from the start, the middle and the
/// end of a seed and a signature, in hex of either case, base64 and
/// base64url: one character shorter than a window passes, a window and
/// one character more are refused as the value's label.
#[test]
fn each_piece_at_a_window_length_is_refused_alone() {
    let secrets = journey_secrets();
    let (sig, seed) = (sample_signature(), recovery_seed());
    let mut refused = Vec::new();
    let mut wrong = Vec::new();
    for (label, value) in [(RECOVERY_SEED, &seed), ("the signature", &sig)] {
        let bytes = unhex(value);
        for (text, window) in [
            (value.to_ascii_lowercase(), 32),
            (value.to_ascii_uppercase(), 32),
            (base64(&bytes, STANDARD, true), 21),
            (base64(&bytes, URL_SAFE, false), 21),
        ] {
            for len in [window - 1, window, window + 1] {
                for start in [0, (text.len() - len) / 2, text.len() - len] {
                    let piece = format!("a piece: {}", &text[start..start + len]);
                    if len < window {
                        let found = check(&after_a_chapter(&[&piece]), &[], &secrets);
                        if !found.is_empty() {
                            wrong.push(format!("{piece}: {found:?}"));
                        }
                    } else {
                        refused.push((label, value.as_str(), vec![piece]));
                    }
                }
            }
        }
    }
    wrong.extend(unrefused(&secrets, &refused));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Item 2: half a value's bytes in decimal (`{:?}` of a 16-byte half of a
/// seed or a 32-byte half of a signature), in one record, both halves in
/// separate records and labelled halves in one record, are refused: every
/// run of 16 bytes is a form.
#[test]
fn a_value_printed_in_decimal_halves_is_refused() {
    let secrets = journey_secrets();
    let (sig, seed) = (sample_signature(), recovery_seed());
    let (sig_bytes, seed_bytes) = (unhex(&sig), unhex(&seed));
    let (lo, hi) = (&seed_bytes[..16], &seed_bytes[16..]);
    let cases: Vec<(&str, &str, Vec<String>)> = vec![
        (RECOVERY_SEED, &seed, vec![format!("seed[..16]: {lo:?}")]),
        (RECOVERY_SEED, &seed, vec![format!("seed[16..]: {hi:?}")]),
        (
            RECOVERY_SEED,
            &seed,
            vec![format!("{lo:?}"), format!("{hi:?}")],
        ),
        (
            RECOVERY_SEED,
            &seed,
            vec![format!("seed_hi: {lo:?}\nseed_lo: {hi:?}")],
        ),
        (
            "the signature",
            &sig,
            vec![
                format!("first half: {:?}", &sig_bytes[..32]),
                format!("second half: {:?}", &sig_bytes[32..]),
            ],
        ),
        (
            "the signature",
            &sig,
            vec![format!("a quarter: {:?}", &sig_bytes[40..56])],
        ),
    ];
    let wrong = unrefused(&secrets, &cases);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `text` cut into pieces of `size` characters, one per line, each after a
/// label that starts and ends with a character of no hex, base64 or
/// base64url form (so that no joined form extends a piece).
#[cfg(test)]
fn labelled_pieces(text: &str, size: usize) -> String {
    text.as_bytes()
        .chunks(size)
        .enumerate()
        .map(|(n, piece)| format!("(part {}) {}", n + 1, String::from_utf8_lossy(piece)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The negatives of the fragment forms, with every committed test key, a
/// signature and an operator key's seed registered: a value printed in
/// labelled pieces one character shorter than a window (31 hex digits, 20
/// base64 or base64url characters), 15 bytes of a value encoded alone (20
/// base64 or base64url characters), a 32-digit hex string and a
/// 21-character base64url string of another value, and decimal lists that
/// hold no 16-byte run of a registered value (a byte in every 16 changed,
/// 15 bytes at the start or in the middle) pass.
#[test]
fn pieces_shorter_than_a_window_and_other_values_pass() {
    let mut secrets = journey_secrets();
    let operator = [0x51u8; 32];
    secrets.add("an operator key's seed", &hex_lower(&operator));
    let (sig, seed) = (sample_signature(), recovery_seed());
    let (sig_bytes, seed_bytes) = (unhex(&sig), unhex(&seed));
    let other: Vec<u8> = (0u8..64)
        .map(|i| i.wrapping_mul(53).wrapping_add(7))
        .collect();
    let mut changed = seed_bytes.clone();
    let mut operator_changed = operator.to_vec();
    for i in [15, 30] {
        changed[i] = changed[i].wrapping_add(1);
        operator_changed[i] = 0x52;
    }
    let cases = [
        labelled_pieces(&sig, 31),
        labelled_pieces(&seed.to_ascii_uppercase(), 31),
        labelled_pieces(&base64(&seed_bytes, STANDARD, true), 20),
        labelled_pieces(&base64(&sig_bytes, URL_SAFE, false), 20),
        format!("15 bytes: {}", base64(&seed_bytes[1..16], STANDARD, true)),
        format!("15 bytes: {}", base64(&sig_bytes[17..32], URL_SAFE, false)),
        format!("another value: {}", &hex_lower(&other)[..32]),
        format!("another value: {}", &base64(&other, URL_SAFE, false)[..21]),
        format!("seed: {changed:?}"),
        format!("seed: {operator_changed:?}"),
        format!("the first bytes: {:?}", &seed_bytes[..15]),
        format!("the first bytes: {:?}", &operator[..15]),
        format!("some bytes: {:?}", &sig_bytes[20..35]),
    ];
    let mut wrong = Vec::new();
    for (case, text) in cases.iter().enumerate() {
        let found = check(&after_a_chapter(&[text]), &[], &secrets);
        if !found.is_empty() {
            wrong.push(format!("case {case}: {found:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The fragment forms follow the label rule: a label that holds a window
/// or the decimal bytes of its value (a fragment, not the value) is printed
/// as `<secret N>`, and a test-key file named after a window as `test-key
/// file #N`; no message holds the fragment.
#[test]
fn a_label_or_file_name_holding_a_fragment_is_never_printed() {
    let seed = recovery_seed();
    let bytes = unhex(&seed);
    let up = seed.to_ascii_uppercase();
    let seed64 = base64(&bytes, STANDARD, true);
    let seed64url = base64(&bytes, URL_SAFE, false);
    let fragments = [
        seed[..32].to_owned(),
        up[32..].to_owned(),
        seed64[22..].to_owned(),
        seed64url[5..27].to_owned(),
        format!("{bytes:?}"),
    ];
    let records = [
        record(0, Kind::Chapter, "M1a-99: a test"),
        record(1, Kind::Output, &format!("seed: {seed}")),
    ];
    let mut wrong = Vec::new();
    for (case, fragment) in fragments.iter().enumerate() {
        let mut secrets = Secrets::new();
        secrets.add(&format!("the seed, whose piece is {fragment}"), &seed);
        let found = check(&records, &[], &secrets);
        if found != ["step 1: the value of <secret 1>"] {
            wrong.push(format!(
                "case {case}: {}",
                printed(Some(found.join("; ")), fragment)
            ));
        }
    }
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("demo-redaction-fragment-labels");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{}.test-key.json", &seed[..32]));
    fs::write(&path, format!(r#"{{"keys":[{{"seed":"{seed}"}}]}}"#)).unwrap();
    let mut secrets = Secrets::new();
    secrets.add_test_key_file(&path);
    let found = check(&records, &[], &secrets);
    if found != ["step 1: the value of <secret 1>"] {
        wrong.push(format!(
            "a file named after a window: {}",
            printed(Some(found.join("; ")), &seed[..32])
        ));
    }
    fs::write(&path, "{").unwrap();
    let mut secrets = Secrets::new();
    secrets.add("the seed", &seed);
    match super::runner::panic_message(|| secrets.add_test_key_file(&path)) {
        Some(message)
            if message.starts_with("test-key file #1: not JSON")
                && !message.contains(&seed[..32]) => {}
        other => wrong.push(format!(
            "a file named after a window, not JSON: {}",
            printed(other, &seed[..32])
        )),
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A machine-specific value gets no fragment forms (the module docs): a
/// host name of 64 hex digits (a container's ID) is refused whole, and its
/// 32-digit half, its bytes in decimal, 16 of its bytes in decimal and 16
/// of them encoded alone in base64url pass.
#[test]
fn a_machine_value_has_no_fragment_forms() {
    let host = sample_signature()[..64].to_owned();
    let mut secrets = Secrets::new();
    secrets.add_machine("the host name", &host);
    assert_eq!(secrets.entries[0].1, std::slice::from_ref(&host));
    let mut wrong = Vec::new();
    for (text, expected) in [
        (
            format!("on {host}"),
            vec!["step 1: the value of the host name"],
        ),
        (format!("on {}", &host[..32]), vec![]),
        (format!("on {:?}", unhex(&host)), vec![]),
        (format!("on {:?}", &unhex(&host)[..16]), vec![]),
        (
            format!("on {}", base64(&unhex(&host)[1..17], URL_SAFE, false)),
            vec![],
        ),
    ] {
        let found = check(&after_a_chapter(&[&text]), &[], &secrets);
        if found != expected {
            wrong.push(format!("{text}: {found:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Whether `form` is a list of decimal bytes, with or without brackets.
#[cfg(test)]
fn is_decimal_list(form: &str) -> bool {
    form.contains(", ")
        && form
            .bytes()
            .all(|b| b.is_ascii_digit() || b", []".contains(&b))
}

/// The decimal lists a value of `bytes` should get, built with `Debug`:
/// the bytes with and without brackets, and every run of 16 of them
/// without brackets when there are at most 128.
#[cfg(test)]
fn expected_lists(bytes: &[u8]) -> BTreeSet<String> {
    let bare = |b: &[u8]| {
        let list = format!("{b:?}");
        list[1..list.len() - 1].to_owned()
    };
    let mut lists = BTreeSet::from([format!("{bytes:?}"), bare(bytes)]);
    if bytes.len() <= 128 {
        lists.extend(bytes.windows(16).map(bare));
    }
    lists
}

/// The number of forms of a value is bounded: a hex value or another value
/// of 8 to 320 characters gets its decimal lists (two, and its 16-byte runs
/// when it has 17 to 128 bytes) and, only when it is an even-length hex
/// value of 32 to 256 characters, windows, at most [`BOUND`] forms in all;
/// a value of 8 to 31 characters gets no window. The committed test keys'
/// values stay under the same bound.
/// The most forms a value may have: a 256-digit hex value has 1259 here
/// (225 hex windows in each case, 452 base64 and 449 base64url windows,
/// those that hold no `+`, `/`, `-` or `_` counted once, 113 decimal runs,
/// two lists and the checker's forms); with no window shared it would have
/// about 1470. The largest committed test key has 182.
#[cfg(test)]
const BOUND: usize = 1500;

#[test]
fn the_fragment_forms_of_a_value_are_bounded() {
    let mut wrong = Vec::new();
    for len in MIN_SECRET_LENGTH..=320 {
        let bytes: Vec<u8> = (0..len.div_ceil(2))
            .map(|i| {
                u8::try_from(i % 256)
                    .unwrap()
                    .wrapping_mul(37)
                    .wrapping_add(11)
            })
            .collect();
        let hex = hex_lower(&bytes)[..len].to_owned();
        let text: String = (0..len)
            .map(|i| char::from(b'g' + u8::try_from(i % 20).unwrap()))
            .collect();
        for (value, is_hex) in [(hex, len.is_multiple_of(2)), (text, false)] {
            let mut secrets = Secrets::new();
            secrets.add("a value", &value);
            let forms = &secrets.entries[0].1;
            let checker: BTreeSet<String> = printed_forms(variants(&value)).into_iter().collect();
            let extra: Vec<&String> = forms.iter().filter(|f| !checker.contains(*f)).collect();
            let lists = extra.iter().filter(|f| is_decimal_list(f)).count();
            let windows = extra.len() - lists;
            let should_window = is_hex && (32..=256).contains(&len);
            let decoded = if is_hex {
                unhex(&value)
            } else {
                value.as_bytes().to_vec()
            };
            if lists != expected_lists(&decoded).len()
                || forms.len() > BOUND
                || (windows > 0) != should_window
            {
                wrong.push(format!(
                    "{len} characters, hex {is_hex}: {} forms, {lists} lists, {windows} windows",
                    forms.len()
                ));
            }
        }
    }
    let long: Vec<u8> = (0u8..128)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    for (value, lists) in [(recovery_seed(), 19), (hex_lower(&long), 115)] {
        let mut secrets = Secrets::new();
        secrets.add("a value", &value);
        let found = secrets.entries[0]
            .1
            .iter()
            .filter(|f| is_decimal_list(f))
            .count();
        if found != lists {
            let len = value.len();
            wrong.push(format!(
                "{len} hex digits: {found} decimal lists, not {lists}"
            ));
        }
    }
    let mut secrets = Secrets::new();
    secrets.add_test_keys();
    for (label, forms) in &secrets.entries {
        if forms.len() > BOUND {
            wrong.push(format!("{label}: {} forms", forms.len()));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Every committed test key's secret values are loaded, the recovery
/// seeds and the TLS private keys among them, and a TLS key's body line or
/// DER hex is refused like its whole PEM text.
#[test]
fn the_committed_test_keys_are_refused() {
    let mut secrets = Secrets::new();
    secrets.add_test_keys();
    let labels: Vec<&str> = secrets
        .entries
        .iter()
        .map(|(label, _)| label.as_str())
        .collect();
    assert!(labels.contains(&"recovery.test-key.json keys[0].seed"));
    // The key is found by its certificate's name, so a fixture added before
    // it moves the index and not this test.
    let fixture: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("conformance/fixtures/_tls/tls.test-key.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let index = fixture["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .position(|c| c["name"] == "server_localhost")
        .expect("a server_localhost certificate");
    let tls_label = format!("tls.test-key.json certificates[{index}].private_key");
    assert!(labels.contains(&tls_label.as_str()));
    let (_, tls) = secrets
        .entries
        .iter()
        .find(|(label, _)| *label == tls_label)
        .unwrap();
    let body_line = tls
        .iter()
        .find(|form| form.len() == 64 && is_pem_body_line(form))
        .expect("a 64-character body line");
    let der_hex = tls
        .iter()
        .find(|form| form.len() > 64 && form.bytes().all(|b| b.is_ascii_hexdigit()))
        .expect("the DER bytes in hex");
    for form in [body_line, der_hex] {
        let records = [
            record(0, Kind::Chapter, "M1a-99: a test"),
            record(1, Kind::Output, form),
        ];
        let problems = check(&records, &[], &secrets);
        assert!(
            problems.iter().any(|p| p.contains(&tls_label)),
            "{problems:?}"
        );
    }
}

/// A token is shown as its type, audience and scope: the value never
/// appears, the line passes the check, and the value itself is refused
/// anywhere else in the transcript.
#[test]
fn a_token_is_shown_without_its_value() {
    let mut secrets = Secrets::new();
    let value = format!(
        "{}J{}.{}.{}",
        "ey", "hbGciOiJFUzI1NiJ9", "eyJzdWIiOiJ3bGQifQ", "c2lnbmF0dXJl"
    );
    let shown = token(
        &mut secrets,
        "access token",
        "https://api.example",
        "read",
        &value,
    );
    assert_eq!(
        shown,
        "access token: audience https://api.example, scope read, value <redacted>"
    );
    let clean = [
        record(0, Kind::Chapter, "M1a-99: a test"),
        record(1, Kind::Output, &shown),
    ];
    assert_eq!(check(&clean, &[], &secrets), Vec::<String>::new());
    let leaked = [
        record(0, Kind::Chapter, "M1a-99: a test"),
        record(1, Kind::Output, &shown),
        record(2, Kind::Note, &format!("raw: {value}")),
    ];
    assert_eq!(
        check(&leaked, &[], &secrets),
        [
            "step 2: JWT-shaped string",
            "step 2: the value of access token",
        ]
    );
}

/// A URL, the values refused alone with their labels, and the values too
/// short to check.
#[cfg(test)]
type UrlCase<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a [&'a str]);

/// Item 2 and D2 of the review of #260: each part of the database URL is
/// refused alone, as the harness's parser decodes it (percent-decoding
/// included); a part shorter than [`MIN_SECRET_LENGTH`] is not checked,
/// like every machine value.
#[test]
fn each_part_of_the_database_url_is_refused_alone() {
    let cases: [UrlCase<'_>; 4] = [
        (
            "postgres://demo_user:plain-password-1@db.example:5432/demo_database",
            &[
                ("plain-password-1", "the database URL's password"),
                ("demo_user", "the database URL's user"),
                ("demo_database", "the database URL's database"),
            ],
            &[],
        ),
        (
            "postgres://demo%5Fuser:p%40ss%2Fw0rd%21x@db.example:5432/demo%5Fdatabase",
            &[
                ("p@ss/w0rd!x", "the database URL's password"),
                ("demo_user", "the database URL's user"),
                ("demo_database", "the database URL's database"),
            ],
            &[],
        ),
        (
            "postgres://demo_user@db.example:5432/demo_database?password=query-pass-01",
            &[("query-pass-01", "the database URL's password")],
            &[],
        ),
        (
            "postgres://usr:short@db.example:5432/db",
            &[],
            &["short", "usr"],
        ),
    ];
    let mut wrong = Vec::new();
    for (url, refused, unchecked) in cases {
        let mut secrets = Secrets::new();
        secrets.add_database_url(url);
        for (value, label) in refused {
            let records = [
                record(0, Kind::Chapter, "M1a-99: a test"),
                record(1, Kind::Output, &format!("connected as {value}")),
            ];
            let found = check(&records, &[], &secrets);
            if !found
                .iter()
                .any(|f| f == &format!("step 1: the value of {label}"))
            {
                wrong.push(format!("{url}: {label} not refused alone: {found:?}"));
            }
        }
        for value in unchecked {
            let records = [
                record(0, Kind::Chapter, "M1a-99: a test"),
                record(1, Kind::Output, &format!("connected as {value}")),
            ];
            let found = check(&records, &[], &secrets);
            if !found.is_empty() {
                wrong.push(format!(
                    "{url}: {value:?}, under 8 characters, refused: {found:?}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// D2, and P2 of the last review of #260: [`Secrets::for_database`]
/// refuses the values this run is known to have, whatever the URL's
/// spelling (inline user info or `user`/`password` parameters, a database
/// path or none, encoded or not): the URL itself, the test database's name,
/// its template's name and a committed test-key seed. How each part of a
/// URL is read is the table-driven
/// `each_part_of_the_database_url_is_refused_alone`'s concern. Nothing
/// here asserts or unwraps before the database is dropped: the checks run
/// under `catch_unwind`, then the database is dropped, then the outcome is
/// asserted (the `TestDb` drop guard would also drop it on a panic).
#[tokio::test]
async fn for_database_refuses_the_run_specific_values() {
    let db = TestDb::create().await;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let secrets = Secrets::for_database(&db);
        let fixture: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/conformance/fixtures/_recovery/recovery.test-key.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let runtime_role = db.runtime_role_name();
        // Each value with the label of its own entry: a value is also
        // refused through another one that it holds (a database name holds
        // the user `skyoauth` of a URL that names the project, as the CI
        // URL did before its rename), so only its own entry shows
        // that it is registered. The label is compared as registered, not
        // as `check` prints it (`<secret N>` when it holds a value).
        let values = [
            (
                IT_DATABASE_URL_VAR,
                env::var(IT_DATABASE_URL_VAR).unwrap_or_default(),
            ),
            (
                "the test database's name",
                runtime_role.trim_end_matches("_runtime").to_owned(),
            ),
            ("the template database's name", db.template().to_owned()),
            (
                "recovery.test-key.json keys[0].seed",
                fixture["keys"][0]["seed"].as_str().unwrap().to_owned(),
            ),
        ];
        let mut wrong = Vec::new();
        for (label, value) in &values {
            if value.len() < MIN_SECRET_LENGTH {
                wrong.push(format!("{label}: shorter than {MIN_SECRET_LENGTH}"));
                continue;
            }
            let text = format!("x {value} y");
            let own = secrets
                .hit(&text)
                .into_iter()
                .any(|index| secrets.entries[index].0 == *label);
            let records = [
                record(0, Kind::Chapter, "M1a-99: a test"),
                record(1, Kind::Output, &text),
            ];
            if !own || check(&records, &[], &secrets).is_empty() {
                wrong.push(format!("{label}: not refused as itself"));
            }
        }
        wrong
    }));
    db.drop([]).await;
    match outcome {
        Ok(wrong) => assert!(wrong.is_empty(), "{}", wrong.join("\n")),
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// Item 4 and D6 of the review of #260: a key repeated in one object of a
/// test-key file is rejected (the Node reader keeps every value; a
/// `serde_json::Value` would keep only the last), and the message holds
/// neither value.
#[test]
fn a_test_key_file_with_a_duplicate_property_is_rejected() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("demo-redaction-duplicate");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut wrong = Vec::new();
    for (label, content) in [
        (
            "nested",
            r#"{"keys":[{"seed":"first-seed-11111111","seed":"second-seed-2222222"}]}"#,
        ),
        (
            "top level",
            r#"{"keys":[{"seed":"first-seed-11111111"}],"keys":[{"seed":"second-seed-2222222"}]}"#,
        ),
        (
            "an escaped spelling",
            r#"{"keys":[{"seed":"first-seed-11111111","s\u0065ed":"second-seed-2222222"}]}"#,
        ),
    ] {
        let path = dir.join("dup.test-key.json");
        fs::write(&path, content).unwrap();
        let message = super::runner::panic_message(|| Secrets::new().add_test_key_file(&path));
        match message {
            Some(m)
                if m.contains("duplicate property")
                    && !m.contains("seed-1")
                    && !m.contains("seed-2") => {}
            other => wrong.push(format!("{label}: {other:?}")),
        }
    }
    let path = dir.join("plain.test-key.json");
    fs::write(
        &path,
        r#"{"keys":[{"seed":"first-seed-11111111"},{"seed":"second-seed-2222222"}]}"#,
    )
    .unwrap();
    let mut secrets = Secrets::new();
    secrets.add_test_key_file(&path);
    assert!(
        secrets
            .hit("x first-seed-11111111 second-seed-2222222")
            .len()
            == 2
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Item 4 and D6: the boundary cases of `tests/demo/agreement.v1.json`,
/// which `scripts/demo/transcript.test.mjs` runs through the Node checker,
/// give the verdicts the file states here too (the format check, then the
/// redaction check). The values are the Node tests' where they have one
/// (`'x'.repeat(MAX_COLUMNS)`, `'a'.repeat(95)`, lines of 100 characters
/// for the byte cap), each with its neighbour across the limit; a case with
/// a `secret_file` is checked against that file's values (the printed form
/// of a value holding a TAB, an ESC or a zero width space).
#[test]
fn rust_and_node_agree_on_the_shared_boundaries() {
    static JOURNEY: super::runner::Journey = super::runner::Journey {
        milestone: "M1a",
        id: "M1a-99",
        title: "agreement",
    };
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("demo/agreement.v1.json");
    let fixture: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let expand = |parts: &serde_json::Value| -> String {
        parts
            .as_array()
            .unwrap()
            .iter()
            .map(|part| match part.as_str() {
                Some(text) => text.to_owned(),
                None => part["repeat"]
                    .as_str()
                    .unwrap()
                    .repeat(usize::try_from(part["times"].as_u64().unwrap()).unwrap()),
            })
            .collect()
    };
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("demo-agreement");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut wrong = Vec::new();
    for case in fixture["transcripts"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut secrets = Secrets::new();
        if let Some(secret_file) = case.get("secret_file") {
            let file = dir.join(secret_file["name"].as_str().unwrap());
            fs::write(&file, secret_file["content"].as_str().unwrap()).unwrap();
            secrets.add_test_key_file(&file);
        }
        let mut bytes = String::new();
        for line in case["lines"].as_array().unwrap() {
            bytes.push_str(&expand(line));
            bytes.push('\n');
        }
        // (line, message) of every problem.
        let found: Vec<(u64, String)> = match super::runner::check_format(&JOURNEY, &bytes) {
            Err(problems) => problems
                .iter()
                .map(|p| {
                    let rest = p.strip_prefix("line ").unwrap();
                    let (n, message) = rest.split_once(": ").unwrap();
                    (n.parse().unwrap(), message.to_owned())
                })
                .collect(),
            Ok(records) => {
                let raw: Vec<&str> = bytes.lines().collect();
                // A problem across records is on the line of the last
                // record, where the Node checker reports it.
                check(&records, &raw, &secrets)
                    .iter()
                    .map(|p| {
                        let step = match p.strip_prefix("steps ") {
                            Some(rest) => rest.split_once(" to ").unwrap().1,
                            None => p.strip_prefix("step ").unwrap(),
                        };
                        let n: u64 = step.split(':').next().unwrap().parse().unwrap();
                        (n + 1, p.clone())
                    })
                    .collect()
            }
        };
        let refused = case["refused"].as_array().unwrap();
        let all_expected = refused.iter().all(|want| {
            let line = want["line"].as_u64().unwrap();
            let rule = want["rule"].as_str().unwrap();
            found.iter().any(|(n, m)| *n == line && m.contains(rule))
        });
        if found.len() != refused.len() || !all_expected {
            wrong.push(format!("{name}: {found:?}"));
        }
    }
    let duplicate = &fixture["duplicate_secret_file"];
    let file = dir.join(duplicate["name"].as_str().unwrap());
    fs::write(&file, duplicate["content"].as_str().unwrap()).unwrap();
    let earlier = duplicate["earlier_value"].as_str().unwrap();
    let mut secrets = Secrets::new();
    match super::runner::panic_message(|| secrets.add_test_key_file(&file)) {
        Some(message) if message.contains("duplicate property") => {}
        _ if !secrets.hit(&format!("seed {earlier}")).is_empty() => {}
        other => wrong.push(format!(
            "the earlier value of a repeated key got through: {other:?}"
        )),
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// P2 of the last review of #260 (b): a test-key file's name or a property
/// path that holds a configured value is never printed, neither by a
/// diagnostic of the file (a repeated key, not JSON) nor in the label of a
/// refused value: it is replaced by a place (`test-key file #N`,
/// `property #N`, `<secret N>`), as the Node checker does.
#[test]
fn a_configured_value_in_a_file_name_or_property_path_is_never_printed() {
    let configured = "zq7configured9";
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("demo-redaction-labels");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let named = format!("{configured}.test-key.json");
    let dup = r#"{"keys":[{"seed":"aaaaaaaa-11","seed":"bbbbbbbb-22"}]}"#;
    let dup_in_path =
        format!(r#"{{"{configured}":{{"seed":"aaaaaaaa-11","seed":"bbbbbbbb-22"}}}}"#);
    let mut wrong = Vec::new();
    // The diagnostics of a file.
    for (label, name, content, expected) in [
        (
            "a repeated key, the file named after the value",
            named.as_str(),
            dup.to_owned(),
            "duplicate property",
        ),
        (
            "a repeated key under the value",
            "plain.test-key.json",
            dup_in_path,
            "duplicate property",
        ),
        (
            "not JSON, the file named after the value",
            named.as_str(),
            "{".to_owned(),
            "not JSON",
        ),
    ] {
        let path = dir.join(name);
        fs::write(&path, content).unwrap();
        let mut secrets = Secrets::new();
        secrets.add("the configured value", configured);
        match super::runner::panic_message(|| secrets.add_test_key_file(&path)) {
            Some(message) if message.contains(expected) && !message.contains(configured) => {}
            other => wrong.push(format!("{label}: {}", printed(other, configured))),
        }
        let _ = fs::remove_file(&path);
    }
    // The label of a refused value.
    for (label, name, content) in [
        (
            "the file named after the value",
            named.as_str(),
            r#"{"keys":[{"seed":"cccccccc-33"}]}"#.to_owned(),
        ),
        (
            "the value in the key path",
            "plain.test-key.json",
            format!(r#"{{"{configured}":{{"seed":"cccccccc-33"}}}}"#),
        ),
    ] {
        let path = dir.join(name);
        fs::write(&path, content).unwrap();
        let mut secrets = Secrets::new();
        secrets.add("the configured value", configured);
        secrets.add_test_key_file(&path);
        let records = [
            record(0, Kind::Chapter, "M1a-99: a test"),
            record(1, Kind::Output, "seed cccccccc-33"),
        ];
        let found = check(&records, &[], &secrets);
        let text = found.join("\n");
        if found.is_empty() || text.contains(configured) {
            wrong.push(format!("{label}: {}", printed(Some(text), configured)));
        }
        let _ = fs::remove_file(&path);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A test's report of `message` with `value` masked, so that a failing
/// test does not print it either.
#[cfg(test)]
fn printed(message: Option<String>, value: &str) -> String {
    message.map_or_else(
        || "no message".to_owned(),
        |m| m.replace(value, "<the configured value>"),
    )
}

/// Follow-up to #260 (C): a URL that names a Unix socket directory, in any
/// spelling the harness's parser reads (`?host=/dir`, a percent-encoded
/// host, a trailing `/`), registers the directory (as given and without a
/// trailing `/`) and the socket file `<dir>/.s.PGSQL.<port>` as machine
/// values: a transcript holding either is refused. So does a host that is
/// a path (from `PGHOST`). A directory shorter
/// than [`MIN_SECRET_LENGTH`] (`/tmp`) is not checked, its socket file is.
#[test]
fn a_socket_directory_in_the_database_url_is_refused() {
    let directory = "the database URL's socket directory";
    let file = "the database URL's socket file";
    let cases: [UrlCase<'_>; 4] = [
        (
            "postgres://demo_user@localhost/demo_database?host=/run/pg-sockets-1",
            &[
                ("/run/pg-sockets-1", directory),
                ("/run/pg-sockets-1/.s.PGSQL.5432", file),
            ],
            &[],
        ),
        (
            "postgres://%2Fvar%2Frun%2Fpostgresql/demo_database",
            &[
                ("/var/run/postgresql", directory),
                ("/var/run/postgresql/.s.PGSQL.5432", file),
            ],
            &[],
        ),
        (
            "postgres:///demo_database?host=/srv/pg-run/&port=5436",
            &[
                ("/srv/pg-run/", directory),
                ("/srv/pg-run", directory),
                ("/srv/pg-run/.s.PGSQL.5436", file),
            ],
            &[],
        ),
        (
            "postgres:///demo_database?host=/tmp",
            &[("/tmp/.s.PGSQL.5432", file)],
            &["/tmp"],
        ),
    ];
    let mut wrong = Vec::new();
    // A host that is a path, as `PGHOST=/run/pg-host-dir` gives it (a URL
    // never does: the parser keeps such a host as the socket).
    let mut secrets = Secrets::new();
    secrets.add_socket(
        &PgConnectOptions::new_without_pgpass()
            .host("/run/pg-host-dir")
            .port(5440),
    );
    for (value, label) in [
        ("/run/pg-host-dir", directory),
        ("/run/pg-host-dir/.s.PGSQL.5440", file),
    ] {
        let records = [
            record(0, Kind::Chapter, "M1a-99: a test"),
            record(1, Kind::Output, &format!("connected through {value} now")),
        ];
        if !check(&records, &[], &secrets).contains(&format!("step 1: the value of {label}")) {
            wrong.push(format!(
                "a host that is a path: {value} not refused as {label}"
            ));
        }
    }
    for (url, refused, unchecked) in cases {
        let mut secrets = Secrets::new();
        secrets.add_database_url(url);
        for (value, label) in refused {
            let records = [
                record(0, Kind::Chapter, "M1a-99: a test"),
                record(1, Kind::Output, &format!("connected through {value} now")),
            ];
            let found = check(&records, &[], &secrets);
            if !found
                .iter()
                .any(|f| f == &format!("step 1: the value of {label}"))
            {
                wrong.push(format!("{url}: {value} not refused as {label}: {found:?}"));
            }
        }
        for value in unchecked {
            let records = [
                record(0, Kind::Chapter, "M1a-99: a test"),
                record(1, Kind::Output, &format!("connected through {value} now")),
            ];
            let found = check(&records, &[], &secrets);
            if !found.is_empty() {
                wrong.push(format!(
                    "{url}: {value:?}, under 8 characters, refused: {found:?}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
