//! The rule of the binary's result writer (`docs/proposals/operator-cli-remote.md`,
//! "S9b PR 1b-b, the trust-source writes, as built", Messages): what is
//! written, and the exit code after an output or an error output that could
//! not be written. The writing itself is the binary's: these functions
//! decide only, so the rule is tested here without a failing descriptor
//! (the binary has no unit tests, and a run of it cannot make its duplicate
//! fail: the standard library reopens a closed descriptor 0 to 2 as
//! `/dev/null` before `main`).

/// Exit 3: an output that could not be written (the binary's `EXIT_IO`).
pub const EXIT_IO: u8 = 3;

/// Exit 5: an outcome that is unknown (the binary's `EXIT_UNKNOWN`).
pub const EXIT_UNKNOWN: u8 = 5;

/// Hands `bytes` to `write` unless there are none: no bytes write nothing,
/// and `write` (which duplicates a descriptor) is not called, so an empty
/// output, every failure's, can never fail and never changes its exit code.
///
/// # Errors
///
/// `write`'s error.
pub fn deliver<E>(bytes: &[u8], write: impl FnOnce(&[u8]) -> Result<(), E>) -> Result<(), E> {
    if bytes.is_empty() {
        return Ok(());
    }
    write(bytes)
}

/// The exit code `code` after the standard output was written (`written`)
/// or not: an output that could not be written is exit 3, whatever the
/// result was but a 5 (an unknown outcome stays one).
#[must_use]
pub const fn after_output(code: u8, written: bool) -> u8 {
    if written || code == EXIT_UNKNOWN {
        code
    } else {
        EXIT_IO
    }
}

/// The exit code `code` after the standard error, the last channel, was
/// written (`written`) or not: as [`after_output`], but when its message
/// says that a write committed (`says_committed`), which no channel could
/// then say, exit 5: its outcome is unknown to the operator, who must not
/// repeat it.
#[must_use]
pub const fn after_errors(code: u8, written: bool, says_committed: bool) -> u8 {
    if !written && says_committed {
        EXIT_UNKNOWN
    } else {
        after_output(code, written)
    }
}

#[cfg(test)]
mod tests;
