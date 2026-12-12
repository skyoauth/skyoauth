//! The source reader the source checks share (`admin_http_private.rs`,
//! `local_transport_private.rs`, `server_runtime_private.rs`): a library
//! file's text with its comments and its string and character literals
//! blanked, and a count of a word as a whole identifier in it.
//!
//! `ungated_writes_private.rs` keeps its own copy of the stripper and the
//! counter, of the same behaviour.
//!
//! The scanner's unit tests are at the end; they run in each test binary
//! that declares this module.

use std::{
    fs,
    path::{Path, PathBuf},
};

/// The service's `src` directory.
pub fn service_src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// Every `.rs` file under `dir`, recursively, pushed onto `files`.
pub fn rust_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

/// `source` with comments and literals blanked: every character of a line
/// or block comment (nested ones included), of a string, byte string or raw
/// string literal and of a character literal becomes a space, but a
/// newline, which stays, so the result has the source's lines and each
/// line its number of characters. A lifetime is code, not a literal.
pub fn strip_comments_and_literals(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let blank = |out: &mut String, run: &[char]| {
        for c in run {
            out.push(if *c == '\n' { '\n' } else { ' ' });
        }
    };
    let is_identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut i = 0;
    while i < chars.len() {
        let rest = &chars[i..];
        let end = if rest.starts_with(&['/', '/']) {
            rest.iter().position(|c| *c == '\n').unwrap_or(rest.len())
        } else if rest.starts_with(&['/', '*']) {
            let (mut depth, mut j) = (0_usize, 0);
            while j < rest.len() {
                if rest[j..].starts_with(&['/', '*']) {
                    depth += 1;
                    j += 2;
                } else if rest[j..].starts_with(&['*', '/']) {
                    depth -= 1;
                    j += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    j += 1;
                }
            }
            j
        } else if rest[0] == 'r'
            && !(i > 0 && is_identifier(chars[i - 1]) && !matches!(chars[i - 1], 'b' | 'c'))
            && {
                let hashes = rest[1..].iter().take_while(|c| **c == '#').count();
                rest.get(1 + hashes) == Some(&'"')
            }
        {
            let hashes = rest[1..].iter().take_while(|c| **c == '#').count();
            let close: Vec<char> = std::iter::once('"')
                .chain(std::iter::repeat_n('#', hashes))
                .collect();
            let body = 2 + hashes;
            body + rest[body..]
                .windows(close.len())
                .position(|window| window == close.as_slice())
                .map_or(rest.len() - body, |at| at + close.len())
        } else if rest[0] == '"' {
            let mut j = 1;
            while j < rest.len() && rest[j] != '"' {
                j += if rest[j] == '\\' { 2 } else { 1 };
            }
            (j + 1).min(rest.len())
        } else if rest[0] == '\'' && rest.get(1) == Some(&'\\') {
            2 + rest[2..]
                .iter()
                .skip(1)
                .position(|c| *c == '\'')
                .map_or(rest.len() - 2, |at| at + 2)
        } else if rest[0] == '\'' && rest.get(2) == Some(&'\'') {
            3
        } else {
            0
        };
        if end == 0 {
            out.push(chars[i]);
            i += 1;
        } else {
            blank(&mut out, &rest[..end]);
            i += end;
        }
    }
    out
}

/// How many times `word` occurs in `text` as a whole identifier: neither
/// preceded nor followed by an ASCII letter, a digit or `_`.
pub fn identifier_count(text: &str, word: &str) -> usize {
    let is_identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(word)
        .filter(|(start, _)| {
            let before = text[..*start].chars().next_back();
            let after = text[start + word.len()..].chars().next();
            !before.is_some_and(is_identifier) && !after.is_some_and(is_identifier)
        })
        .count()
}

/// Every `.rs` file under the directories `dirs`, sorted as paths (by
/// component, so `foo/bar.rs` comes before `foo.rs`, unlike their text).
pub fn sorted_rust_files(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for dir in dirs {
        rust_files(dir, &mut files);
    }
    files.sort();
    files
}

/// Every library source file of the workspace (the service's `src` and the
/// scenario crate's `src`), relative to the workspace, with its stripped
/// text, its unit tests left out ([`without_unit_tests`]), in the order of
/// [`sorted_rust_files`].
pub fn library_sources() -> Vec<(String, String)> {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    sorted_rust_files(&[service_src(), workspace.join("tests/src")])
        .into_iter()
        .map(|file| {
            let name = file
                .strip_prefix(workspace)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let source = strip_comments_and_literals(&fs::read_to_string(&file).unwrap());
            (name, without_unit_tests(source))
        })
        .collect()
}

/// The code before the file's `#[cfg(test)] mod tests`: unit tests are in
/// no build but `cfg(test)`.
pub fn without_unit_tests(mut code: String) -> String {
    if let Some(at) = code.find("\n#[cfg(test)]\nmod tests") {
        code.truncate(at);
    }
    code
}

/// The stripped text of the service's source file `relative` (to `src`).
pub fn read_stripped(relative: &str) -> String {
    strip_comments_and_literals(&fs::read_to_string(service_src().join(relative)).unwrap())
}

/// The text with all whitespace removed.
pub fn squeezed(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

/// The stripper keeps code and the layout, and blanks each kind of
/// comment and literal; a comment opener inside a literal and a quote
/// inside a comment or a raw string start nothing.
#[test]
fn the_scanner_blanks_comments_and_literals_and_keeps_the_layout() {
    let source = r##"let a = "x // y"; // a "quoted" note
/* outer /* inner */ still
   two lines */ let b = 'c';
let c = r#"raw " quote"#; let d = b"bytes"; let e = br"x";
let f = '\''; let g = "a\"b"; let h = "/*"; let i = 1;
fn j<'k>(_: &'k str) -> char { '"' } // é
"##;
    let stripped = strip_comments_and_literals(source);
    let widths =
        |text: &str| -> Vec<usize> { text.lines().map(|line| line.chars().count()).collect() };
    assert_eq!(widths(&stripped), widths(source), "{stripped}");
    assert!(stripped.ends_with('\n'));
    assert_eq!(
        stripped.lines().map(squeezed).collect::<Vec<_>>(),
        [
            "leta=;",
            "",
            "letb=;",
            "letc=;letd=b;lete=b;",
            "letf=;letg=;leth=;leti=1;",
            "fnj<'k>(_:&'kstr)->char{}",
        ],
        "{stripped}"
    );
    // An unterminated literal or comment runs to the end.
    for open in ["\"x", "r#\"x\"", "/* x /* y */", "'\\x"] {
        let text = format!("a {open}\nb");
        assert_eq!(squeezed(&strip_comments_and_literals(&text)), "a", "{text}");
    }
}

/// A word counts only as a whole identifier, in code and in a stripped
/// text alike.
#[test]
fn the_identifier_count_matches_whole_identifiers_only() {
    let text = "admin_http admin_http_x xadmin_http admin_http::y (admin_http)\n_admin_http admin_http9 admin_http";
    assert_eq!(identifier_count(text, "admin_http"), 4);
    assert_eq!(identifier_count("", "a"), 0);
    assert_eq!(identifier_count("a", "a"), 1);
    assert_eq!(identifier_count("é_a a", "a"), 1);
    let stripped = strip_comments_and_literals("x // x\n\"x\" 'x' x");
    assert_eq!(identifier_count(&stripped, "x"), 2);
}

/// The library sources are the service's and the scenario crate's, named
/// from the workspace, and their unit tests are left out.
#[test]
fn the_library_sources_leave_out_unit_tests() {
    let sources = library_sources();
    for file in [
        "service/src/lib.rs",
        "service/src/main.rs",
        "tests/src/lib.rs",
    ] {
        assert!(
            sources.iter().any(|(name, _)| name == file),
            "{file} is not listed"
        );
    }
    // Sorted and unique as paths, the order of `sorted_rust_files`.
    let names: Vec<&Path> = sources.iter().map(|(name, _)| Path::new(name)).collect();
    assert!(names.windows(2).all(|pair| pair[0] < pair[1]), "{names:?}");
    assert_eq!(
        without_unit_tests("fn a() {}\n#[cfg(test)]\nmod tests {\n    fn b() {}\n}\n".into()),
        "fn a() {}"
    );
    assert_eq!(
        without_unit_tests("fn a() {}\n#[cfg(test)]\nmod other;\n".into()),
        "fn a() {}\n#[cfg(test)]\nmod other;\n"
    );
}

/// A file `foo.rs` beside a directory `foo` holding `bar.rs`: the files
/// are listed, `.rs` files only, sorted by path component (`foo/bar.rs`
/// first), not by text (where `foo.rs` would be first).
#[test]
fn the_files_are_sorted_as_paths() {
    // A directory of this run's own: each binary declaring this module runs
    // the test, and two runs of one binary may share a target directory.
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("source-scan")
        .join(format!(
            "{}-{}",
            env!("CARGO_CRATE_NAME"),
            std::process::id()
        ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("foo")).unwrap();
    for file in ["foo.rs", "foo/bar.rs", "foo/notes.txt"] {
        fs::write(dir.join(file), "").unwrap();
    }
    let files = sorted_rust_files(std::slice::from_ref(&dir));
    let names: Vec<String> = files
        .iter()
        .map(|file| {
            let name = file.strip_prefix(&dir).unwrap().to_string_lossy();
            name.replace('\\', "/")
        })
        .collect();
    assert_eq!(names, ["foo/bar.rs", "foo.rs"]);
    assert!(!names.is_sorted(), "the text order differs");
    let paths: Vec<&Path> = names.iter().map(Path::new).collect();
    assert!(paths.windows(2).all(|pair| pair[0] < pair[1]));
    fs::remove_dir_all(&dir).unwrap();
}
