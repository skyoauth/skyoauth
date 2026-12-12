//! The binary runs the server on the library's `server_runtime()`, which
//! pins the blocking pool (`skyoauth_service::runtime`;
//! `docs/proposals/s7-admin-listener.md`, sections 2(a) and 4(a)), not on
//! a runtime of `#[tokio::main]`'s defaults or one of its own.
//!
//! The source check reads `main.rs` with comments and string and character
//! literals blanked, as `admin_http_private.rs` does: `main` is a plain
//! `fn main() -> ExitCode` that calls `server_runtime()` and `block_on`s on
//! it; `main.rs` names `server_runtime` in its import and in `main` only,
//! and names no `tokio::main`, no runtime `Builder` and no `Runtime`.
//!
//! It needs no database, so it is not `#[ignore]`d (inferred).

use std::{
    fs,
    path::{Path, PathBuf},
};

fn service_src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// `source` with comments and literals blanked: as
/// `local_transport_private.rs`'s and `admin_http_private.rs`'s function of
/// the same name.
fn strip_comments_and_literals(source: &str) -> String {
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

fn identifier_count(text: &str, word: &str) -> usize {
    let is_identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(word)
        .filter(|(start, _)| {
            let before = text[..*start].chars().next_back();
            let after = text[start + word.len()..].chars().next();
            !before.is_some_and(is_identifier) && !after.is_some_and(is_identifier)
        })
        .count()
}

fn read_stripped(relative: &str) -> String {
    strip_comments_and_literals(&fs::read_to_string(service_src().join(relative)).unwrap())
}

/// The text with all whitespace removed.
fn squeezed(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn main_runs_on_the_server_runtime() {
    let main = read_stripped("main.rs");
    let all = squeezed(&main);
    assert!(!all.contains("tokio::main"), "main.rs names `tokio::main`");
    assert!(!all.contains("asyncfnmain("), "`main` is async");
    for word in [
        "Builder",
        "Runtime",
        "new_multi_thread",
        "new_current_thread",
    ] {
        assert_eq!(identifier_count(&main, word), 0, "main.rs names `{word}`");
    }

    // `main` itself builds the server runtime and runs the server on it.
    let start = main
        .find("\nfn main() -> ExitCode {")
        .expect("main.rs defines a plain `fn main() -> ExitCode`");
    let body = &main[start..start + main[start..].find("\n}").unwrap()];
    let body_squeezed = squeezed(body);
    assert_eq!(
        body_squeezed.matches("server_runtime()").count(),
        1,
        "`main` builds the server runtime once: {body}"
    );
    assert!(body_squeezed.contains(".block_on("), "{body}");
    // Named in `main` and in its import only.
    assert_eq!(identifier_count(&main, "server_runtime"), 2, "{main}");
    assert!(all.contains("runtime::server_runtime"), "{main}");
}

/// `server_runtime` applies the pinned constant: its body sets
/// `max_blocking_threads(SERVER_MAX_BLOCKING_THREADS)` exactly once, on the
/// multi-thread builder with every driver enabled. The unit test pins the
/// constant; this pins that the runtime uses it.
#[test]
fn server_runtime_applies_the_blocking_pool_bound() {
    let runtime = read_stripped("runtime.rs");
    let start = runtime
        .find("pub fn server_runtime()")
        .expect("runtime.rs defines `server_runtime`");
    let body = &runtime[start..start + runtime[start..].find("\n}").unwrap()];
    let body = squeezed(body);
    for needle in [
        "Builder::new_multi_thread()",
        ".enable_all()",
        ".max_blocking_threads(SERVER_MAX_BLOCKING_THREADS)",
        ".build()",
    ] {
        assert_eq!(body.matches(needle).count(), 1, "`{needle}` in {body}");
    }
    assert_eq!(body.matches("max_blocking_threads").count(), 1, "{body}");
}
