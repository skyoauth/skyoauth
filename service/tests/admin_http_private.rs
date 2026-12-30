//! The admin router is served only by the admin listener, and nothing but
//! the rustls acceptor (`admin_http/serve/tls.rs`, which the listener's
//! entry `admin_http::AdminListener` serves through) and, under
//! `test-support`, the tests' fake acceptor can make the peer identity it
//! trusts (`crate::admin_http`, D5).
//!
//! The source checks read the library's code, comments and string and
//! character literals blanked:
//!
//! - `admin_router` is named only under `src/admin_http/`, in the service
//!   and in the scenario crate's library; `lib.rs` names `admin_http` only
//!   in its `pub mod`, `main.rs` names neither the router nor `AdminPeer`
//!   (it starts the admin listener through its entry, `AdminListener`, on
//!   an `AdminState` it builds, in one `use` of `admin_http`), and `app()`
//!   merges, nests
//!   and falls back to nothing (the plaintext `app()` answering 404 on every
//!   `/admin` path is the unit test
//!   `the_plaintext_app_answers_404_for_every_admin_path`);
//! - `AdminPeer` is built in `peer.rs` only, in exactly two places (the
//!   acceptor's `from_peer_spki`, which takes the trust anchor references
//!   the chain verified under, and the `test-support` fake acceptor's
//!   `with_peer`, behind `with_admin_peer` and `with_admin_peer_anchored`);
//!   its two private fields are the identity and the references, and the
//!   unchecked peer of `with_admin_peer` (no anchored check) is compiled
//!   only under `cfg(any(test, feature = "test-support"))`;
//!   its one derive is `Clone`, its `impl`s outside `cfg(test)` are the
//!   three of `peer.rs` before its unit tests (no `Default`, `From`,
//!   `FromStr` or `Deserialize`; the unit tests' module adds a test-only
//!   inherent `impl`, the `references` accessor, which the count leaves
//!   out with the rest of that module); `from_peer_spki` is
//!   `pub(in crate::admin_http)`, named outside `peer.rs` once, by the
//!   rustls acceptor (`serve/tls.rs`), and carries no `expect(dead_code)`
//!   any more: the admin listener's wiring (S7b-4) made the acceptor live;
//!   `with_admin_peer` sits in the `cfg(feature = "test-support")` module;
//!   and no file of `admin_http` reads a request header or uses `#[path]`
//!   or `include!`;
//! - the phases a request runs before its write's transaction
//!   (`authenticate`, `read_approval`) are called only from the keyset
//!   version create and the approve, the routes whose registered deadline
//!   class has more than one phase;
//! - every admin transaction begins with the anchored check: the state's
//!   pool begins a transaction only in `begin_bounded`, which only
//!   `bounded_read` (every read path's) and `run_write` call, and those two
//!   are the only callers of `check_anchor`;
//! - the admin router is built from its route registration alone (the
//!   fold of `routes` over `registered` in `mod.rs`, where each route is
//!   given its deadline class, read without its binding names): no other
//!   `route`, `route_service`, `nest`, `nest_service` or `merge` call in
//!   `admin_http` (a `route_layer` adds no route).
//!
//! The compile probes check the library as a dependent crate sees it,
//! without features, as `ungated_writes_private.rs` does (and in its target
//! directory, to build the workspace once): the build emits no diagnostic
//! (so no dead code is left behind a guard), the public items of
//! `admin_http` resolve, `admin_http::test_support` and its two functions do
//! not, and naming the
//! private fields (E0451), calling `from_peer_spki` (E0624) or asking for a
//! `Default`, a `From` or a `FromStr` (E0277) fails to compile.
//!
//! It needs no database, so it is not `#[ignore]`d (inferred), and runs
//! offline from the crates the outer build has already fetched.
//!
//! The source reader is the shared `source_scan` module's. The library
//! sources it lists leave the unit tests out: they are in no build but
//! `cfg(test)`, where `from_peer_spki` may be called.

mod source_scan;

use std::{
    collections::BTreeSet,
    env,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;
use source_scan::{identifier_count, library_sources, read_stripped, service_src, squeezed};

#[test]
fn the_admin_router_is_wired_nowhere() {
    let sources = library_sources();
    for (name, code) in &sources {
        let in_admin_http = name.starts_with("service/src/admin_http/");
        for word in ["admin_router", "AdminState", "ADMIN_ROUTES"] {
            // `main` builds the admin listener's state (checked below).
            let allowed = in_admin_http || (word == "AdminState" && name == "service/src/main.rs");
            assert!(
                allowed || identifier_count(code, word) == 0,
                "{name} names `{word}`: the admin router is served only by the admin \
                 listener, behind the rustls acceptor (D5)"
            );
        }
        if !in_admin_http && name != "service/src/lib.rs" && name != "service/src/main.rs" {
            assert_eq!(
                identifier_count(code, "admin_http"),
                0,
                "{name} names `admin_http`"
            );
        }
    }
    let lib = read_stripped("lib.rs");
    assert_eq!(identifier_count(&lib, "admin_http"), 1);
    assert!(squeezed(&lib).contains("pubmodadmin_http;"));
    let main = read_stripped("main.rs");
    assert!(
        squeezed(&main).contains("skyoauth_service::app(jwks_pool.clone())"),
        "{main}"
    );
    for word in ["admin_router", "ADMIN_ROUTES", "AdminPeer"] {
        assert_eq!(identifier_count(&main, word), 0, "main.rs names `{word}`");
    }
    // `main` starts the admin listener through its entry, on a state it
    // builds: one `use` of `admin_http`, of the entry, the state and the
    // timeouts, and nothing else of it.
    assert_eq!(identifier_count(&main, "admin_http"), 1, "{main}");
    assert!(
        squeezed(&main).contains("admin_http::{AdminListener,AdminState,AdminTimeouts},"),
        "{main}"
    );

    // `app()` routes `/healthz` and the JWKS only: no merge, nest or
    // fallback service could pull another router in.
    let start = lib.find("pub fn app(").expect("lib.rs defines `app()`");
    let body = &lib[start..start + lib[start..].find("\n}").unwrap()];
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
    assert!(
        squeezed(body)
            .contains(".route(HEALTH_PATH,get(healthz)).route(jwks::PATH,get(jwks::serve))"),
        "{body}"
    );
}

/// The name of the function whose body holds `code`'s end: the identifier
/// after the last `fn `.
fn enclosing_function(code: &str) -> String {
    let at = code.rfind("fn ").expect("inside a function") + 3;
    code[at..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

/// The pre-transaction phases of a request (`authenticate`, the credential
/// check in a read transaction of its own, and `read_approval`, the
/// approve's reads) are called, outside unit tests, only by the write
/// extractor (`write::check_credential`, before every write's body) and
/// `approvals::approve`: `admin_http::serve` (`RouteClass::phases`) counts
/// them per class, so a new caller, which adds a phase to a route, fails
/// here until the classes are reviewed.
#[test]
fn the_pre_transaction_phases_are_the_tabled_ones() {
    let mut callers = Vec::new();
    for (name, code) in library_sources() {
        if !name.starts_with("service/src/admin_http/") {
            continue;
        }
        for phase in ["authenticate", "read_approval"] {
            for (at, _) in code.match_indices(&format!("{phase}(")) {
                let head = &code[..at];
                let joined = head
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                // Part of a longer identifier, or the definition.
                if joined || head.trim_end().ends_with("fn") {
                    continue;
                }
                let file = name.trim_start_matches("service/src/admin_http/");
                callers.push((file.to_owned(), enclosing_function(head), phase));
            }
        }
    }
    callers.sort();
    assert_eq!(
        callers,
        [
            (
                "approvals.rs".to_owned(),
                "approve".to_owned(),
                "read_approval"
            ),
            (
                "write.rs".to_owned(),
                "check_credential".to_owned(),
                "authenticate"
            ),
        ]
    );
}

/// Every admin transaction runs the anchored check (`check_anchor`, D5)
/// before its caller reads anything, by construction: outside unit tests,
/// the library's `admin_http` code uses the state's pool only to begin a
/// transaction in `begin_bounded` (and to read the pool's acquire timeout
/// in `serve.rs` and its size, for the in-flight cap, in `listen.rs`),
/// `begin_bounded` is called only by `bounded_read`, the
/// one transaction of every read path (the reads, the approval reads,
/// `authenticate`), and by `run_write`, a write's, and those two are the
/// only callers of `check_anchor`; in each, the check comes after the
/// begin (and in `run_write` before `authenticate_operator`). It is a pin
/// on the source text: a read path that calls `check_anchor` or
/// `begin_bounded` itself, or begins a transaction on `state.pool`, fails
/// here, and the database tests of `write.rs` (`a_mismatched_anchor_is_401_*`)
/// check the 401s themselves. Not seen here: a fully qualified call
/// (`AdminPeer::check_anchor(..)`) and a second pool reached otherwise.
#[test]
fn every_admin_transaction_begins_with_the_anchored_check() {
    let is_identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut sites = Vec::new();
    for (name, code) in library_sources() {
        let Some(file) = name.strip_prefix("service/src/admin_http/") else {
            continue;
        };
        for word in ["check_anchor", "begin_bounded", "pool"] {
            for (at, _) in code.match_indices(word) {
                let head = &code[..at];
                let tail = &code[at + word.len()..];
                // Part of a longer identifier, or the definition.
                if head.chars().next_back().is_some_and(is_identifier)
                    || tail.chars().next().is_some_and(is_identifier)
                    || head.trim_end().ends_with("fn")
                {
                    continue;
                }
                let site = if word == "pool" {
                    // The pool as a field (`state.pool`) and what is done
                    // with it; a binding or a type of that name is not it.
                    if !head.ends_with('.') {
                        continue;
                    }
                    let tail = squeezed(tail);
                    let method: String = tail
                        .strip_prefix('.')
                        .unwrap_or_default()
                        .chars()
                        .take_while(|c| is_identifier(*c))
                        .collect();
                    format!("pool.{method}")
                } else {
                    if !squeezed(tail).starts_with('(') {
                        continue;
                    }
                    word.to_owned()
                };
                sites.push((file.to_owned(), enclosing_function(head), site));
            }
        }
    }
    sites.sort();
    let expected = [
        ("listen.rs", "serve", "pool.options"),
        ("operations.rs", "bounded_read", "begin_bounded"),
        ("operations.rs", "bounded_read", "check_anchor"),
        ("serve.rs", "of_state", "pool.options"),
        ("write.rs", "begin_bounded", "pool.begin_with"),
        ("write.rs", "open_write", "begin_bounded"),
        ("write.rs", "open_write", "check_anchor"),
    ]
    .map(|(file, function, site)| (file.to_owned(), function.to_owned(), site.to_owned()));
    assert_eq!(sites, expected);
    // In `bounded_read`, the bounded transaction is begun before the
    // anchor is checked in it, and the check's refusal is returned (`?`).
    let body = function_body("admin_http/operations.rs", "bounded_read");
    let begin = body.find("begin_bounded(").expect("`bounded_read` begins");
    let check = body.find(".check_anchor(").expect("`bounded_read` checks");
    assert!(begin < check, "{body}");
    let statement = &body[check..check + body[check..].find(';').expect("a statement")];
    assert!(statement.ends_with(".await?"), "{body}");
    // In `open_write`, the anchor is checked after the begin and before the
    // credential (`a_mismatched_anchor_is_401_before_the_write_reads_the_credential`
    // in `write.rs` is the same order seen from the store).
    let body = function_body("admin_http/write.rs", "open_write");
    let begin = body.find("begin_bounded(").expect("`open_write` begins");
    let check = body.find(".check_anchor(").expect("`open_write` checks");
    let credential = body
        .find("authenticate_operator(")
        .expect("`open_write` authenticates");
    assert!(begin < check && check < credential, "{body}");
    // A write and its dry run open the transaction the same way, and the dry
    // run's file names no commit.
    for (file, function) in [
        ("admin_http/write.rs", "run_write"),
        ("admin_http/dry_run.rs", "run_dry_run"),
    ] {
        let body = function_body(file, function);
        assert!(body.contains("open_write("), "{function}: {body}");
    }
    let dry = read_stripped("admin_http/dry_run.rs");
    assert_eq!(identifier_count(&dry, "commit"), 0, "{dry}");
    // Nor does a statement it sends: its lines but the comment lines, string
    // literals included, hold neither word that commits in SQL.
    let sent: String = std::fs::read_to_string(service_src().join("admin_http/dry_run.rs"))
        .expect("the dry run's source")
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .map(|line| format!("{}\n", line.to_ascii_uppercase()))
        .collect();
    for word in ["COMMIT", "END"] {
        assert_eq!(identifier_count(&sent, word), 0, "{word}: {sent}");
    }
    // No library code reaches the driver's transaction control, which could
    // commit a transaction it only borrows.
    for (name, code) in library_sources() {
        assert_eq!(
            identifier_count(&code, "TransactionManager"),
            0,
            "{name} names `TransactionManager`"
        );
    }
}

/// The squeezed body of the function `name` in the stripped service source
/// `file`, between its braces.
fn function_body(file: &str, name: &str) -> String {
    let code = squeezed(&read_stripped(file));
    let start = code
        .find(&format!("fn{name}"))
        .unwrap_or_else(|| panic!("{file} defines `{name}`"));
    let body = &code[start..];
    let body = &body[body.find('{').expect("a body")..];
    body[1..closing(body)].to_owned()
}

/// The index of the bracket that closes the one opening `text` (`(` or
/// `{`), counting both kinds.
fn closing(text: &str) -> usize {
    let mut depth = 0usize;
    for (at, c) in text.char_indices() {
        match c {
            '(' | '{' => depth += 1,
            ')' | '}' => {
                depth -= 1;
                if depth == 0 {
                    return at;
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced brackets: {text}");
}

/// Whether `name` is a binding a pattern names: an identifier, not `_`.
fn is_binding(name: &str) -> bool {
    name != "_"
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The route-adding calls in squeezed code, by method name: a call is
/// counted with or without explicit generic arguments (`.merge(` and
/// `.merge::<_>(`), and `.route_layer(` is not a route-adding call.
fn route_adding_calls(code: &str) -> Vec<&'static str> {
    let mut calls = Vec::new();
    for (call, generic) in [
        (".route(", ".route::<"),
        (".route_service(", ".route_service::<"),
        (".nest(", ".nest::<"),
        (".nest_service(", ".nest_service::<"),
        (".merge(", ".merge::<"),
    ] {
        for _ in code.matches(call).chain(code.matches(generic)) {
            calls.push(call);
        }
    }
    calls
}

#[test]
fn the_route_scan_counts_generic_argument_calls_and_not_route_layer() {
    for code in [
        "r.route(\"/a\",m)",
        "r.merge(o)",
        "r.merge::<_>(o)",
        "r.nest::<S>(\"/a\",o)",
        "r.route_service::<S>(\"/a\",o)",
        "r.nest_service(\"/a\",o)",
    ] {
        assert_eq!(route_adding_calls(code).len(), 1, "{code}");
    }
    for code in ["r.route_layer(l)", "r.route_layer::<_>(l)", "r.layer(l)"] {
        assert!(route_adding_calls(code).is_empty(), "{code}");
    }
}

/// The admin router is built from its route registration alone: the one
/// route-adding call (`.route(`, `.route_service(`, `.nest(`,
/// `.nest_service(` or `.merge(`) of the library's `admin_http` code is
/// the `.route(` of the fold of `routes` over `registered` in `mod.rs`,
/// which gives every route its deadline class and which the serve loop's
/// classifier (`route_class`) reads. A route added to the router outside
/// the registration, so without a class, fails here; one added to the
/// registration without a class does not compile. A `.route_layer(` adds
/// no route (it layers the routes already added), so it is not counted,
/// and the fold is read without its binding names: its closure routes, on
/// the router it is given, the path and the method router of each route
/// `registered` lists, starting from an empty router.
#[test]
fn the_admin_router_is_built_from_its_registration_only() {
    let mut calls = Vec::new();
    for (name, code) in library_sources() {
        let Some(file) = name.strip_prefix("service/src/admin_http/") else {
            continue;
        };
        let code = squeezed(&code);
        for call in route_adding_calls(&code) {
            calls.push((file.to_owned(), call));
        }
    }
    assert_eq!(calls, [("mod.rs".to_owned(), ".route(")]);

    // The body of `routes`, which holds that one `.route(` call.
    let module = squeezed(&read_stripped("admin_http/mod.rs"));
    let header = "fnroutes()->Router<AdminState>";
    let start = module.find(header).expect("mod.rs defines `routes`") + header.len();
    let body = &module[start..];
    let body = &body[1..closing(body)];
    // `registered()`, folded from an empty router; whatever follows the
    // fold adds no route (the count above).
    let fold = "registered().into_iter().fold(";
    assert!(
        body.starts_with(fold),
        "`routes` folds `registered`: {body}"
    );
    let arguments = &body[fold.len() - 1..];
    let arguments = &arguments[1..closing(arguments)];
    let closure = arguments
        .strip_prefix("Router::new(),|")
        .unwrap_or_else(|| panic!("the fold starts from an empty router: {body}"));
    // `|router, (_, path, _, methods)|`, under any names.
    let (parameters, call) = closure.split_once('|').expect("the fold's closure");
    let (router, route) = parameters.split_once(',').expect("two parameters");
    let fields: Vec<&str> = route
        .strip_prefix('(')
        .and_then(|route| route.strip_suffix(')'))
        .expect("a route is a tuple")
        .split(',')
        .collect();
    let [_, path, _, methods] = fields[..] else {
        panic!("a route is a method, a path, a class and a method router: {route}");
    };
    for binding in [router, path, methods] {
        assert!(is_binding(binding), "`{binding}` in {body}");
    }
    let call = call
        .strip_prefix('{')
        .and_then(|call| call.strip_suffix('}'))
        .unwrap_or(call);
    assert_eq!(
        call,
        format!("{router}.route({path},{methods})"),
        "the fold routes each registered path to its method router"
    );
}

/// Whether a stripped line starts an `impl` block or the struct's
/// definition rather than building a value.
fn is_item_header(line: &str) -> bool {
    let line = line.trim_start();
    ["impl ", "impl<", "pub struct ", "struct "]
        .iter()
        .any(|prefix| line.starts_with(prefix))
}

/// The rustls acceptor's source: the one caller of `from_peer_spki`.
const ACCEPTOR: &str = "service/src/admin_http/serve/tls.rs";

#[test]
fn the_admin_peer_is_built_only_by_the_acceptor_and_the_fake_one() {
    let sources = library_sources();
    for (name, code) in &sources {
        // A function that returns a peer (`-> AdminPeer {`, as the serve
        // loop's `Accepted::peer` does) builds none.
        let squeezed = squeezed(code).replace("->AdminPeer{", "");
        if name == "service/src/admin_http/peer.rs" {
            continue;
        }
        assert!(
            !squeezed.contains("AdminPeer{"),
            "{name} builds or implements `AdminPeer`"
        );
        // The rustls acceptor calls it once, on a chain that verified.
        let callers = usize::from(name == ACCEPTOR);
        assert_eq!(identifier_count(code, "from_peer_spki"), callers, "{name}");
        assert_eq!(identifier_count(code, "with_admin_peer"), 0, "{name}");
        assert!(
            !code
                .lines()
                .any(|line| is_item_header(line) && identifier_count(line, "AdminPeer") > 0),
            "{name} implements a trait for `AdminPeer`"
        );
    }
    assert!(
        sources.iter().any(|(name, _)| name == ACCEPTOR),
        "the rustls acceptor is {ACCEPTOR}"
    );
    for (name, code) in &sources {
        if !name.starts_with("service/src/admin_http/") {
            continue;
        }
        let squeezed = squeezed(code);
        for escape in ["#[path", "path=", "include!(", "include_str!("] {
            assert!(!squeezed.contains(escape), "{name} uses `{escape}`");
        }
        for word in ["HeaderMap", "TypedHeader", "remote_addr", "ConnectInfo"] {
            assert_eq!(identifier_count(code, word), 0, "{name} names `{word}`");
        }
    }
    // The request side (the peer extractor, the handlers, the object
    // bodies, the router) reads no header and no URI; the write extractor
    // (`write.rs`) reads exactly the `Content-Type` header and whether the
    // URI has a query, once each; only the response side writes headers
    // (`headers_mut`, in `error.rs` and the response layer, which sets
    // `no-store` and removes `Allow`).
    for file in [
        "peer.rs",
        "operations.rs",
        "approvals.rs",
        "policy.rs",
        "identity.rs",
        "keysets.rs",
        "sources.rs",
        "egress.rs",
        "resource_servers.rs",
        "assignments.rs",
        "actions.rs",
        "checkers.rs",
        "tenants.rs",
        "principals.rs",
        "services.rs",
        "bindings.rs",
        "grants.rs",
        "objects.rs",
        "mod.rs",
    ] {
        let code = read_stripped(&format!("admin_http/{file}"));
        let code = &code[..code.find("#[cfg(test)]").unwrap_or(code.len())];
        for word in ["headers", "uri", "Uri", "OriginalUri", "Host"] {
            assert_eq!(identifier_count(code, word), 0, "{file} names `{word}`");
        }
    }
    let write = read_stripped("admin_http/write.rs");
    let write = &write[..write.find("#[cfg(test)]").expect("write.rs has unit tests")];
    for (word, count) in [
        ("headers", 1),
        ("uri", 1),
        ("Uri", 0),
        ("OriginalUri", 0),
        ("Host", 0),
    ] {
        assert_eq!(
            identifier_count(write, word),
            count,
            "write.rs names `{word}`"
        );
    }
    let write = squeezed(write);
    assert!(write.contains("parts.headers.get_all(header::CONTENT_TYPE)"));
    assert!(write.contains("parts.uri.query().is_some()"));
    // The serve loop (`serve.rs`, up to its test stub) reads the request's
    // method and path once, to pick the request deadline, and no header;
    // it writes the connection's peer into every request's extensions.
    let serve = read_stripped("admin_http/serve.rs");
    let serve = &serve[..serve.find("mod stub").expect("serve.rs has its test stub")];
    for (word, count) in [
        ("headers", 0),
        ("uri", 1),
        ("Uri", 0),
        ("OriginalUri", 0),
        ("Host", 0),
        ("extensions_mut", 1),
    ] {
        assert_eq!(
            identifier_count(serve, word),
            count,
            "serve.rs names `{word}`"
        );
    }
    assert!(squeezed(serve).contains("request.extensions_mut().insert(self.peer.clone());"));

    let peer = read_stripped("admin_http/peer.rs");
    // The unit tests at the end build peers through `from_peer_spki` only;
    // they are left out of the counts below.
    let code = &peer[..peer.find("#[cfg(test)]").expect("peer.rs has unit tests")];
    let lines: Vec<&str> = code.lines().collect();

    let headers: Vec<String> = lines
        .iter()
        .filter(|line| is_item_header(line) && identifier_count(line, "AdminPeer") > 0)
        .map(|line| line.trim().to_owned())
        .collect();
    assert_eq!(
        headers,
        [
            "pub struct AdminPeer {",
            "impl AdminPeer {",
            "impl fmt::Debug for AdminPeer {",
            "impl<S: Send + Sync> FromRequestParts<S> for AdminPeer {",
        ],
        "the definition and the impls of `AdminPeer`"
    );
    let definition = lines
        .iter()
        .position(|line| line.trim() == "pub struct AdminPeer {")
        .unwrap();
    let attributes: Vec<&str> = lines[..definition]
        .iter()
        .rev()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
        .take_while(|line| line.starts_with("#["))
        .collect();
    assert_eq!(
        attributes,
        ["#[derive(Clone)]"],
        "the attributes of `AdminPeer`"
    );
    assert_eq!(
        lines[definition + 1..definition + 4]
            .iter()
            .map(|line| line.trim())
            .collect::<Vec<_>>(),
        ["public_identity: String,", "anchors: Anchors,", "}"],
        "two private fields: the identity and the trust anchor references"
    );
    // The unchecked peer (no anchored check) exists only in a test build
    // or under `test-support`: its variant, the check's arm that passes it,
    // and the fake acceptor's `with_admin_peer`, inside the gated module.
    let squeezed_code = squeezed(code);
    assert_eq!(identifier_count(code, "Unchecked"), 3, "{code}");
    assert!(squeezed_code.contains("#[cfg(any(test,feature=))]Unchecked,"));
    assert!(squeezed_code.contains("#[cfg(any(test,feature=))]Anchors::Unchecked=>returnOk(()),"));

    // Exactly two values are built: `Self { .. }` in `from_peer_spki` and
    // `AdminPeer { .. }` in the fake acceptor's `with_peer`, which
    // `with_admin_peer` and `with_admin_peer_anchored` call.
    assert_eq!(squeezed_code.matches("Self{").count(), 1);
    let builds: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| !is_item_header(line) && squeezed(line).contains("AdminPeer{"))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        builds.len(),
        1,
        "one `AdminPeer {{ .. }}` outside item headers"
    );
    let test_support = squeezed_code
        .find("#[cfg(feature=)]#[doc(hidden)]pubmodtest_support{")
        .expect("`test_support` is gated on the feature and hidden");
    let build_at = squeezed(&lines[..builds[0]].join("\n")).len();
    assert!(build_at > test_support, "the literal is in `test_support`");
    assert!(
        squeezed_code.rfind("Anchors::Unchecked").unwrap() > test_support,
        "the third `Unchecked` is the fake acceptor's, in `test_support`"
    );
    assert!(
        squeezed_code.contains("implAdminPeer{pub(incrate::admin_http)fnfrom_peer_spki("),
        "`from_peer_spki` keeps its visibility, first in its `impl`, and no guard"
    );
    assert!(
        !squeezed_code.contains("expect(dead_code"),
        "the wiring removed `peer.rs`'s dead-code guards"
    );
    let spki = squeezed_code.find("fnfrom_peer_spki(").unwrap();
    let self_at = squeezed_code.find("Self{").unwrap();
    assert!(
        spki < self_at && self_at < test_support,
        "`Self {{ .. }}` is the acceptor's"
    );
    // The feature gate of the re-export.
    let module = read_stripped("admin_http/mod.rs");
    let module = squeezed(&module[..module.find("#[cfg(test)]\nmod tests").unwrap()]);
    assert!(module.contains("#[cfg(feature=)]#[doc(hidden)]pubusepeer::test_support;"));
    assert_eq!(module.matches("test_support").count(), 1);
}

/// The environment a nested `cargo` or `rustc` must not inherit (as in
/// `ungated_writes_private.rs`).
fn is_inherited_build_setting(key: &OsString) -> bool {
    let key = key.to_string_lossy();
    let keep = ["CARGO_HOME", "CARGO_NET_", "CARGO_HTTP_", "CARGO_REGISTR"];
    if key.starts_with("CARGO") || key.starts_with("__CARGO") {
        return !keep.iter().any(|prefix| key.starts_with(prefix));
    }
    matches!(
        key.as_ref(),
        "RUSTFLAGS"
            | "RUSTDOCFLAGS"
            | "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "LLVM_PROFILE_FILE"
            | "MAKEFLAGS"
            | "MFLAGS"
    )
}

fn clean_command(program: impl Into<OsString>) -> Command {
    let mut command = Command::new(program.into());
    for (key, _) in env::vars_os() {
        if is_inherited_build_setting(&key) {
            command.env_remove(key);
        }
    }
    command
}

fn text(output: &Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stderr).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stdout));
    text
}

/// The library checked without features: its `.rmeta` and the directories
/// of every artifact of the build.
struct PlainLibrary {
    rmeta: PathBuf,
    deps: BTreeSet<PathBuf>,
}

fn is_service_library(message: &Value) -> bool {
    let kinds = message["target"]["kind"].as_array();
    message["target"]["name"] == "skyoauth_service"
        && kinds.is_some_and(|kinds| kinds.iter().any(|kind| kind == "lib"))
}

fn check_plain_library(target_dir: &Path) -> PlainLibrary {
    let cargo = env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into());
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let output = clean_command(cargo)
        .arg("check")
        .args(["--locked", "--offline", "--quiet"])
        .arg("--manifest-path")
        .arg(&manifest)
        .args(["--workspace", "--lib", "--bins"])
        .arg("--target-dir")
        .arg(target_dir)
        .args(["--message-format", "json"])
        .output()
        .expect("cargo runs");
    assert!(
        output.status.success(),
        "cargo check of the plain workspace failed:\n{}",
        text(&output)
    );
    let mut found = None;
    let mut deps = BTreeSet::new();
    let mut diagnostics = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if message["reason"] == "compiler-message" && is_service_library(&message) {
            let rendered = message["message"]["rendered"].as_str().unwrap_or("?");
            diagnostics.push(rendered.to_owned());
            continue;
        }
        if message["reason"] != "compiler-artifact" {
            continue;
        }
        let filenames = message["filenames"].as_array().into_iter().flatten();
        for file in filenames.filter_map(Value::as_str) {
            if let Some(dir) = Path::new(file).parent() {
                deps.insert(dir.to_path_buf());
            }
        }
        if !is_service_library(&message) {
            continue;
        }
        // The default features only (the `ed25519-recovery` switch, on by
        // default until the release-time change): never `test-support`.
        assert_eq!(
            message["features"],
            serde_json::json!(["default", "ed25519-recovery"]),
            "the plain library was built with other features than the defaults"
        );
        let rmeta = message["filenames"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .find(|name| name.ends_with(".rmeta"))
            .expect("the library's metadata");
        found = Some(PathBuf::from(rmeta));
    }
    assert!(
        diagnostics.is_empty(),
        "the library without `test-support` emitted diagnostics (dead code or an \
         unfulfilled `expect`):\n{}",
        diagnostics.join("\n")
    );
    let rmeta = found.expect("cargo reported the library's artifact");
    PlainLibrary { rmeta, deps }
}

fn compile_probe(library: &PlainLibrary, dir: &Path, name: &str, source: &str) -> Output {
    let file = dir.join(format!("{name}.rs"));
    fs::write(&file, source).unwrap();
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let mut command = clean_command(rustc);
    command
        .args(["--edition", "2024", "--crate-type", "lib"])
        .args([
            "--emit",
            "metadata",
            "--color",
            "never",
            "--crate-name",
            name,
        ]);
    for dir in &library.deps {
        command
            .arg("-L")
            .arg(format!("dependency={}", dir.display()));
    }
    command
        .arg("--extern")
        .arg(format!("skyoauth_service={}", library.rmeta.display()))
        .arg("--out-dir")
        .arg(dir)
        .arg(&file)
        .output()
        .expect("rustc runs")
}

/// Asserts that `source` fails to compile with `code` (and so not for an
/// unrelated reason).
#[track_caller]
fn assert_refused(library: &PlainLibrary, probes: &Path, name: &str, source: &str, code: &str) {
    let output = compile_probe(library, probes, name, source);
    let output_text = text(&output);
    assert!(
        !output.status.success(),
        "probe `{name}` compiles:\n{source}"
    );
    assert!(
        output_text.contains(&format!("error[{code}]")),
        "probe `{name}` failed, but not with {code}:\n{output_text}"
    );
}

#[test]
fn a_dependent_crate_cannot_make_an_admin_peer() {
    // The target directory of `ungated_writes_private.rs`: the same build,
    // checked once (cargo's lock serializes the two tests).
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let library = check_plain_library(&base.join("ungated-writes-private").join("target"));
    let probes = base.join("admin-http-private").join("probes");
    fs::create_dir_all(&probes).unwrap();

    // The control: the public items resolve and a peer is usable.
    let control = compile_probe(
        &library,
        &probes,
        "admin_http_control",
        "pub use skyoauth_service::admin_http::{\n\
             ADMIN_ROUTES, AdminHttpError, AdminPeer, AdminState, DEFAULT_PAGE_SIZE, ErrorCode,\n\
             RETRY_AFTER_SECONDS, admin_router, from_admin_write, from_approval, from_id,\n\
             from_identity, from_keyset_write, from_operation_read, from_registry,\n\
             from_source_write,\n\
         };\n\
         pub fn identity(peer: &AdminPeer) -> &str { peer.public_identity() }\n\
         pub fn copy(peer: &AdminPeer) -> AdminPeer { peer.clone() }\n",
    );
    assert!(
        control.status.success(),
        "the control probe must compile:\n{}",
        text(&control)
    );

    let peer = "skyoauth_service::admin_http::AdminPeer";
    assert_refused(
        &library,
        &probes,
        "admin_http_literal",
        &format!(
            "pub fn f() -> {peer} {{ {peer} {{ public_identity: String::new(), anchors: todo!() }} }}\n"
        ),
        "E0451",
    );
    assert_refused(
        &library,
        &probes,
        "admin_http_acceptor",
        &format!("pub fn f() {{ let _ = {peer}::from_peer_spki(&[], Vec::new()); }}\n"),
        "E0624",
    );
    for (name, source) in [
        (
            "admin_http_default",
            format!("pub fn f() -> {peer} {{ Default::default() }}\n"),
        ),
        (
            "admin_http_from_string",
            format!("pub fn f() -> {peer} {{ <{peer} as From<String>>::from(String::new()) }}\n"),
        ),
        (
            "admin_http_from_str",
            format!("pub fn f() -> {peer} {{ <{peer} as From<&str>>::from(\"\") }}\n"),
        ),
        (
            "admin_http_parse",
            format!("pub fn f() -> {peer} {{ \"\".parse::<{peer}>().unwrap() }}\n"),
        ),
        (
            "admin_http_try_from",
            format!(
                "pub fn f() -> {peer} {{ <{peer} as TryFrom<String>>::try_from(String::new()).unwrap() }}\n"
            ),
        ),
    ] {
        assert_refused(&library, &probes, name, &source, "E0277");
    }
    for (name, path) in [
        ("admin_http_test_support", "admin_http::test_support"),
        (
            "admin_http_with_peer",
            "admin_http::test_support::with_admin_peer",
        ),
        (
            "admin_http_with_anchored_peer",
            "admin_http::test_support::with_admin_peer_anchored",
        ),
    ] {
        let output = compile_probe(
            &library,
            &probes,
            name,
            &format!("pub use skyoauth_service::{path};\n"),
        );
        assert!(
            !output.status.success(),
            "`{path}` resolves without `test-support`"
        );
        let output_text = text(&output);
        assert!(
            output_text.contains("error[E0432]") || output_text.contains("error[E0433]"),
            "`{path}` failed, but not as a missing path:\n{output_text}"
        );
    }
    // The defining module is private, not missing.
    let output = compile_probe(
        &library,
        &probes,
        "admin_http_peer_module",
        "pub use skyoauth_service::admin_http::peer::AdminPeer;\n",
    );
    assert!(text(&output).contains("error[E0603]"), "{}", text(&output));
}
