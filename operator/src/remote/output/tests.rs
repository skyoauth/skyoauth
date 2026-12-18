use super::*;

/// An empty output is not handed to the writer, so it can never fail; any
/// other output is, and its error is the writer's.
// Mutant: the empty-write skip removed (an empty output duplicates a
// descriptor and can fail, changing a failure's exit code).
#[test]
fn an_empty_output_is_not_written() {
    let mut calls = 0;
    let empty: Result<(), &str> = deliver(b"", |_| {
        calls += 1;
        Err("duplicated")
    });
    assert_eq!(empty, Ok(()));
    assert_eq!(calls, 0);
    let mut seen = Vec::new();
    let written: Result<(), &str> = deliver(b"result: ok\n", |bytes| {
        seen.extend_from_slice(bytes);
        Err("closed")
    });
    assert_eq!(written, Err("closed"));
    assert_eq!(seen, b"result: ok\n");
}

/// An output that could not be written is exit 3, but never lowers a 5;
/// one that was written keeps the code.
// Mutant: the failed sink assigned exit 3 unconditionally (an unknown
// outcome, 5, lowered to 3); the written case changing the code.
#[test]
fn a_lost_output_is_exit_3_but_never_lowers_5() {
    for code in 0..=6 {
        assert_eq!(after_output(code, true), code, "{code} written");
    }
    for code in [0, 1, 2, 3, 4, 6] {
        assert_eq!(after_output(code, false), EXIT_IO, "{code} lost");
    }
    assert_eq!(after_output(EXIT_UNKNOWN, false), EXIT_UNKNOWN);
}

/// An error output that could not be written is as a lost output, but a
/// message saying a write committed that no channel could then say is
/// exit 5; written, it keeps the code.
// Mutant: `says_committed` ignored (3 where 5 is owed), or taken when the
// error output was written; the 5 lowered to 3.
#[test]
fn a_lost_error_output_that_says_committed_is_exit_5() {
    for code in 0..=6 {
        assert_eq!(after_errors(code, true, true), code, "{code} written");
        assert_eq!(after_errors(code, true, false), code, "{code} written");
        assert_eq!(after_errors(code, false, true), EXIT_UNKNOWN, "{code}");
    }
    for code in [0, 1, 2, 3, 4, 6] {
        assert_eq!(after_errors(code, false, false), EXIT_IO, "{code} lost");
    }
    assert_eq!(after_errors(EXIT_UNKNOWN, false, false), EXIT_UNKNOWN);
}
