//! The local bootstrap and recovery transport is served by the server's
//! `serve()` only (`crate::local_transport`, "Served by `serve()`";
//! `docs/proposals/local-socket-binding.md`, section 3): the binary's
//! `main.rs` constructs and binds it, and nothing else of the service or of
//! the scenario crate's library starts it; `app()`, the HTTP router, knows
//! nothing of it.
//!
//! The source check reads the library's code, comments and string and
//! character literals blanked, through the shared `source_scan` module, as
//! `admin_http_private.rs` does:
//! `LocalTransport`, `LocalListener` and `local_transport` are named only
//! under `src/local_transport/`, in the service and in the scenario crate's
//! library, in `lib.rs`'s one `#[cfg(unix)] pub mod` and in `main.rs`;
//! `main.rs` constructs the transport once, and names no Unix socket type
//! nor `peer_cred` (it binds no socket but through the transport); and
//! `app()` names none of them and merges, nests and falls back to nothing.
//!
//! It needs no database, so it is not `#[ignore]`d (inferred).

mod source_scan;

use source_scan::{identifier_count, library_sources, read_stripped, squeezed};

/// The names that would start or reach the transport.
const TRANSPORT_NAMES: [&str; 3] = ["local_transport", "LocalTransport", "LocalListener"];

#[test]
fn the_local_transport_is_served_by_main_only() {
    let sources = library_sources();
    for file in ["service/src/local_transport/mod.rs", "service/src/main.rs"] {
        assert!(
            sources.iter().any(|(name, _)| name == file),
            "{file} moved: update this test"
        );
    }
    for (name, code) in &sources {
        if name.starts_with("service/src/local_transport/")
            || name == "service/src/lib.rs"
            || name == "service/src/main.rs"
        {
            continue;
        }
        for word in TRANSPORT_NAMES {
            assert_eq!(
                identifier_count(code, word),
                0,
                "{name} names `{word}`: the local transport is started by the server's \
                 `serve()` only (see its module docs, \"Served by `serve()`\")"
            );
        }
    }
    let lib = read_stripped("lib.rs");
    assert_eq!(identifier_count(&lib, "local_transport"), 1);
    assert!(squeezed(&lib).contains("#[cfg(unix)]pubmodlocal_transport;"));
    for word in ["LocalTransport", "LocalListener"] {
        assert_eq!(identifier_count(&lib, word), 0, "lib.rs names `{word}`");
    }

    // `serve()` constructs the one transport and binds it; `main.rs` binds
    // no Unix socket of its own.
    let main = read_stripped("main.rs");
    let main_squeezed = squeezed(&main);
    assert!(
        main_squeezed.contains("skyoauth_service::app(jwks_pool.clone())"),
        "{main}"
    );
    assert_eq!(
        main_squeezed.matches("LocalTransport::new(").count(),
        1,
        "main.rs constructs the transport once: {main}"
    );
    for word in ["UnixListener", "UnixStream", "peer_cred"] {
        assert_eq!(identifier_count(&main, word), 0, "main.rs names `{word}`");
    }

    // `app()` routes `/healthz` and the JWKS only and names no transport: no
    // merge, nest or fallback service could pull one in.
    let start = lib.find("pub fn app(").expect("lib.rs defines `app()`");
    let body = &lib[start..start + lib[start..].find("\n}").unwrap()];
    for word in TRANSPORT_NAMES {
        assert_eq!(identifier_count(body, word), 0, "`app()` names `{word}`");
    }
    for word in [
        "merge",
        "nest",
        "nest_service",
        "fallback",
        "fallback_service",
        "route_service",
        "layer",
    ] {
        assert_eq!(
            identifier_count(body, word),
            0,
            "`app()` calls `{word}`: {body}"
        );
    }
    assert_eq!(identifier_count(body, "route"), 2, "{body}");
}
