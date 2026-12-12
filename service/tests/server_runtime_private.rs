//! The binary runs the server on the library's `server_runtime()`, which
//! pins the blocking pool (`skyoauth_service::runtime`;
//! `docs/proposals/s7-admin-listener.md`, sections 2(a) and 4(a)), not on
//! a runtime of `#[tokio::main]`'s defaults or one of its own.
//!
//! The source check reads `main.rs` with comments and string and character
//! literals blanked, through the shared `source_scan` module, as
//! `admin_http_private.rs` does: `main` is a plain
//! `fn main() -> ExitCode` that calls `server_runtime()` and `block_on`s on
//! it; `main.rs` names `server_runtime` in its import and in `main` only,
//! and names no `tokio::main`, no runtime `Builder` and no `Runtime`.
//!
//! It needs no database, so it is not `#[ignore]`d (inferred).

mod source_scan;

use source_scan::{identifier_count, read_stripped, squeezed};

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
