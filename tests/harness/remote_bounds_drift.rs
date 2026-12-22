//! Drift checks of the bounds the remote client copies from the service
//! (`docs/skyoauth-tasks.md`, "Operator remote egress allowlist: a drift
//! check and a real-listener test" (a) and "Operator remote keyset-version
//! reads: open" (g)): `skyoauth-operator` keeps no dependency on
//! `skyoauth-service` (its manifest), so `operator/src/remote/reads.rs`
//! holds copies, private to that module, of the service's
//! `MAX_DESTINATION_BYTES` (`service/src/admin/egress.rs`, the column's
//! `octet_length(exact_destination) <= 2048` of
//! `service/migrations/0002_foundation.sql`) and of `EARLIEST_MICROSECONDS`
//! and `LATEST_MICROSECONDS` (`service/src/persistence/registry/model.rs`,
//! `pub(crate)` there). This package depends on both crates, but neither
//! copy nor the window's constants are public, so the checks read the
//! source text: each constant's one definition, its type and its value (an
//! integer literal, or `i64::MAX` or `i64::MIN` plus or minus one; any other
//! form fails, so a rewrite is noticed, not passed). The service's
//! `MAX_DESTINATION_BYTES` is public and is compared as compiled.
//!
//! Each value is also held to the one the documents give: 2048 bytes
//! (the tasks row (a); `docs/proposals/operator-cli-remote.md`, PR 4a's
//! entry shape: "1 to 2048 bytes, the client's copy of the service's
//! `MAX_DESTINATION_BYTES`"), -210866803200000000 and `i64::MAX - 1` (the
//! tasks row (g)).
//!
//! Not scenario tests: no name here matches `a\d\d_`, and the registry does
//! not list them. They need no server and no database.

use std::path::PathBuf;

use skyoauth_service::admin::MAX_DESTINATION_BYTES;

/// The operator's copies.
const OPERATOR_READS: &str = "operator/src/remote/reads.rs";
/// The service's window.
const SERVICE_MODEL: &str = "service/src/persistence/registry/model.rs";
/// The egress allowlist's table.
const FOUNDATION: &str = "service/migrations/0002_foundation.sql";

/// The text of `relative`, a path from the workspace's root.
fn source(relative: &str) -> String {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", relative]
        .iter()
        .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// The type and value of the one item `const NAME: TYPE = VALUE;` of
/// `text` (with or without a visibility), on one line. Fails when there is
/// none, more than one, or a value [`value`] does not read.
fn constant(text: &str, name: &str, file: &str) -> (String, i128) {
    let items: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter_map(|line| {
            let line = ["pub(crate) ", "pub(super) ", "pub "]
                .iter()
                .find_map(|visibility| line.strip_prefix(visibility))
                .unwrap_or(line);
            line.strip_prefix(&format!("const {name}:"))
        })
        .collect();
    let [item] = items.as_slice() else {
        panic!("{file}: {} definitions of {name}: {items:?}", items.len());
    };
    let (kind, rest) = item
        .split_once('=')
        .unwrap_or_else(|| panic!("{file}: {name}: {item}"));
    let expression = rest
        .trim()
        .strip_suffix(';')
        .unwrap_or_else(|| panic!("{file}: {name} is not on one line: {item}"));
    let value = value(expression).unwrap_or_else(|| panic!("{file}: {name} = {expression}"));
    (kind.trim().to_owned(), value)
}

/// The value of `expression`: an integer literal (`_` separators, an
/// optional `-`), `i64::MAX` or `i64::MIN`, or one of them, then `+ 1` or
/// `- 1`. `None` for anything else.
fn value(expression: &str) -> Option<i128> {
    let term = |term: &str| -> Option<i128> {
        match term {
            "i64::MAX" => Some(i64::MAX.into()),
            "i64::MIN" => Some(i64::MIN.into()),
            literal => {
                let digits = literal.strip_prefix('-').unwrap_or(literal);
                let valid = digits.starts_with(|c: char| c.is_ascii_digit())
                    && digits.bytes().all(|b| b.is_ascii_digit() || b == b'_');
                valid.then(|| literal.replace('_', "").parse().ok())?
            }
        }
    };
    match expression.split(' ').collect::<Vec<_>>()[..] {
        [one] => term(one),
        [left, "-", "1"] => Some(term(left)? - 1),
        [left, "+", "1"] => Some(term(left)? + 1),
        _ => None,
    }
}

/// The reader itself: each accepted form's value, and a form it does not
/// read is a failure, not a value.
#[test]
fn the_constant_reader_reads_each_form_and_refuses_others() {
    assert_eq!(value("2048"), Some(2048));
    assert_eq!(
        value("-210_866_803_200_000_000"),
        Some(-210_866_803_200_000_000)
    );
    assert_eq!(value("i64::MAX - 1"), Some(i128::from(i64::MAX) - 1));
    assert_eq!(value("i64::MIN + 1"), Some(i128::from(i64::MIN) + 1));
    for other in ["i64::MAX - 2", "1 << 11", "2048usize", "-", "_1", "MAX", ""] {
        assert_eq!(value(other), None, "{other}");
    }
    let text = "/// doc\npub(super) const A: usize = 7;\nconst B: i64 = i64::MAX - 1;\n";
    assert_eq!(constant(text, "A", "t"), ("usize".to_owned(), 7));
    assert_eq!(
        constant(text, "B", "t"),
        ("i64".to_owned(), i128::from(i64::MAX) - 1)
    );
    for missing in ["C", "const A"] {
        let read = std::panic::catch_unwind(|| constant(text, missing, "t"));
        assert!(read.is_err(), "{missing}");
    }
    let twice = format!("{text}const A: usize = 7;\n");
    assert!(std::panic::catch_unwind(|| constant(&twice, "A", "t")).is_err());
}

/// The client's `MAX_DESTINATION_BYTES` is the service's (as compiled), a
/// `usize` of 2048, and the column's bound in the `0002` migration is the
/// same number, in one check.
#[test]
fn the_clients_destination_bound_is_the_services_and_the_columns() {
    let (kind, client) = constant(
        &source(OPERATOR_READS),
        "MAX_DESTINATION_BYTES",
        OPERATOR_READS,
    );
    assert_eq!(kind, "usize");
    assert_eq!(client, i128::try_from(MAX_DESTINATION_BYTES).unwrap());
    assert_eq!(client, 2048, "the documented bound");

    let migration = source(FOUNDATION);
    let check = "CHECK (octet_length(exact_destination) <= ";
    let bounds: Vec<&str> = migration
        .match_indices(check)
        .map(|(at, _)| {
            let rest = &migration[at + check.len()..];
            &rest[..rest.find(')').unwrap()]
        })
        .collect();
    assert_eq!(bounds, [client.to_string()], "{FOUNDATION}");
}

/// The client's keyset version window, `EARLIEST_MICROSECONDS` and
/// `LATEST_MICROSECONDS`, is the service's: the same type and value each,
/// and the documented -210866803200000000 and `i64::MAX - 1`.
#[test]
fn the_clients_keyset_window_is_the_services() {
    let client = source(OPERATOR_READS);
    let service = source(SERVICE_MODEL);
    for (name, documented) in [
        ("EARLIEST_MICROSECONDS", -210_866_803_200_000_000_i128),
        ("LATEST_MICROSECONDS", i128::from(i64::MAX) - 1),
    ] {
        let copy = constant(&client, name, OPERATOR_READS);
        let own = constant(&service, name, SERVICE_MODEL);
        assert_eq!(copy, own, "{name}");
        assert_eq!(copy, ("i64".to_owned(), documented), "{name}");
    }
}
