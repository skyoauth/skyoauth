//! The admin listener's timeout configuration (S7a-2 of
//! `docs/proposals/s7-admin-listener.md`, section 2(b)): the two bounds of
//! every admin transaction, the writes' and the reads', [`LOCK_TIMEOUT_VAR`] and
//! [`STATEMENT_TIMEOUT_VAR`], parsed by [`AdminTimeouts::from_lookup`], and
//! the request deadline D derived from them ([`request_deadline`]).
//!
//! A library only: nothing reads the process environment here. `main`
//! passes its lookup to [`AdminTimeouts::from_lookup`] when an admin
//! listener is configured and sets them on the `AdminState` it hands to
//! the admin listener (S7b-4), whose serve loop (S7a-4) derives D from
//! them. The other admin listener variables of the note (the
//! address, the TLS files, the trust anchors, the connection limit) are
//! parsed by the `listener` child module (S7b-2), the server key's kinds
//! checked by `server_key`.

use std::{ffi::OsString, fmt, ops::RangeInclusive, time::Duration};

use super::write::{DEFAULT_LOCK_TIMEOUT, DEFAULT_STATEMENT_TIMEOUT};

// The listener's configuration (S7b-2): the rustls acceptor
// (`serve::tls`, S7b-3) builds its TLS configuration from it, and the
// admin listener's entry (`admin_http::listen`, S7b-4) binds its addresses.
pub(in crate::admin_http) mod listener;
mod server_key;

/// Environment variable holding the `lock_timeout` of every admin
/// transaction, the writes' and the reads', in milliseconds: from 1 to
/// 60000, and at most the
/// statement bound ([`STATEMENT_TIMEOUT_VAR`]); unset or empty is 5000
/// ([`DEFAULT_LOCK_TIMEOUT`]). A stricter `lock_timeout` of the session
/// still wins (the minimum, see [`effective_bound`](super::effective_bound)):
/// the setting of the login role the service connects as, or of the
/// database. A setting on the `NOLOGIN` group role (the runtime role the
/// login is a member of) is not applied to its members, and a startup
/// option of the connection (`PGOPTIONS`, the connection options) overrides
/// a stricter role value, so the session's value can be looser than the
/// role's.
pub const LOCK_TIMEOUT_VAR: &str = "SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS";
/// Environment variable holding the `statement_timeout` of every admin
/// transaction, the writes' and the reads', in milliseconds: from 1 to
/// 300000; unset or empty
/// is 30000 ([`DEFAULT_STATEMENT_TIMEOUT`]). A value below the lock
/// bound's default, 5000, also needs [`LOCK_TIMEOUT_VAR`], set to at most
/// that value: the lock bound is at most the statement bound. A stricter
/// session setting still wins, as for [`LOCK_TIMEOUT_VAR`].
///
/// One wait is the exception to both variables and to such a setting: an
/// issuer key's write waits for the instance's authority key under at least
/// [`KEY_WAIT_FLOOR`](crate::admin::issuer_key::KEY_WAIT_FLOOR) (public-api
/// API-162).
pub const STATEMENT_TIMEOUT_VAR: &str = "SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS";

/// The bounds of [`LOCK_TIMEOUT_VAR`], in milliseconds.
const LOCK_TIMEOUT_MILLIS: RangeInclusive<u64> = 1..=60_000;
/// The bounds of [`STATEMENT_TIMEOUT_VAR`], in milliseconds.
const STATEMENT_TIMEOUT_MILLIS: RangeInclusive<u64> = 1..=300_000;

/// What [`request_deadline`] adds to the acquire timeout and the statement
/// bound: room for the request's work outside its statements (the
/// note, 2(b): 10 s).
pub const DEADLINE_MARGIN: Duration = Duration::from_secs(10);

/// The request deadline D of the admin listener (the note, 2(b), ruled by
/// the lead, 2026-12-12: derived, never a constant under configurable
/// bounds): `acquire_timeout` (the pool's,
/// `SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS`, default 10 s, at most 300 s)
/// plus `statement_bound` (the parsed
/// [`AdminTimeouts::statement_timeout`], default 30 s, at most 300 s) plus
/// [`DEADLINE_MARGIN`]: 50 s by default, 610 s at most, and never below
/// either bound. Saturating, so never a panic.
///
/// On a write the deadline answers 503 without `Retry-After` (the outcome
/// is unknown, API-162; lead ruling, 2026-12-12), never a promise of a
/// rollback. The serve loop (S7a-4) derives each route class's deadline
/// with it, both bounds times the class's sequential pool acquisitions;
/// nothing runs that loop until S7b.
#[must_use]
pub fn request_deadline(acquire_timeout: Duration, statement_bound: Duration) -> Duration {
    acquire_timeout
        .saturating_add(statement_bound)
        .saturating_add(DEADLINE_MARGIN)
}

/// The two bounds of the admin writes and reads, as parsed from [`LOCK_TIMEOUT_VAR`] and
/// [`STATEMENT_TIMEOUT_VAR`] ([`AdminTimeouts::from_lookup`]); `Default`
/// is the unset configuration, 5 s and 30 s. An
/// [`AdminState`](super::AdminState) takes them with
/// [`AdminState::with_timeouts`](super::AdminState::with_timeouts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminTimeouts {
    lock_timeout: Duration,
    statement_timeout: Duration,
}

impl Default for AdminTimeouts {
    fn default() -> Self {
        Self {
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
            statement_timeout: DEFAULT_STATEMENT_TIMEOUT,
        }
    }
}

/// An admin timeout configuration error. Messages name the variable,
/// never its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminConfigError {
    /// The named variable is not UTF-8. The value is not kept.
    NotUtf8(&'static str),
    /// The named variable is not a decimal integer: only the ASCII digits
    /// `0` to `9`, no sign, space or unit. The value is not kept.
    NotANumber(&'static str),
    /// The named variable is below its lower bound, `min`.
    BelowRange { var: &'static str, min: u64 },
    /// The named variable is above its upper bound, `max` (a number too
    /// large for 64 bits included).
    AboveRange { var: &'static str, max: u64 },
    /// [`LOCK_TIMEOUT_VAR`] is above the statement bound (the value of
    /// [`STATEMENT_TIMEOUT_VAR`], or its default).
    LockAboveStatement,
    /// [`STATEMENT_TIMEOUT_VAR`] is below the lock bound's default
    /// ([`DEFAULT_LOCK_TIMEOUT`]) while [`LOCK_TIMEOUT_VAR`] is unset: the
    /// lock bound, which the operator never set, would be above it. It
    /// names the statement variable, which the operator did set.
    StatementBelowLockDefault,
}

impl fmt::Display for AdminConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotUtf8(var) => write!(f, "{var} is not UTF-8"),
            Self::NotANumber(var) => write!(
                f,
                "{var} must be a whole number of milliseconds (digits only)"
            ),
            Self::BelowRange { var, min } => write!(f, "{var} must be at least {min}"),
            Self::AboveRange { var, max } => write!(f, "{var} must be at most {max}"),
            Self::LockAboveStatement => write!(
                f,
                "{LOCK_TIMEOUT_VAR} must be at most the statement bound \
                 ({STATEMENT_TIMEOUT_VAR}, default 30000)"
            ),
            Self::StatementBelowLockDefault => write!(
                f,
                "{STATEMENT_TIMEOUT_VAR} must be at least the lock bound, whose default \
                 is 5000 ({LOCK_TIMEOUT_VAR} unset): set {LOCK_TIMEOUT_VAR} to at most \
                 the statement bound too"
            ),
        }
    }
}

impl std::error::Error for AdminConfigError {}

impl AdminConfigError {
    /// The variable the error is about: the name, never its value. A lock
    /// bound above the statement bound names [`LOCK_TIMEOUT_VAR`].
    #[must_use]
    pub fn variable(&self) -> &'static str {
        match self {
            Self::NotUtf8(var)
            | Self::NotANumber(var)
            | Self::BelowRange { var, .. }
            | Self::AboveRange { var, .. } => var,
            Self::LockAboveStatement => LOCK_TIMEOUT_VAR,
            Self::StatementBelowLockDefault => STATEMENT_TIMEOUT_VAR,
        }
    }
}

impl AdminTimeouts {
    /// Reads [`LOCK_TIMEOUT_VAR`] and [`STATEMENT_TIMEOUT_VAR`] through
    /// `lookup`, which maps a variable name to its value; an empty value
    /// counts as unset, as for every other variable of the service. Each
    /// is a whole number of milliseconds within its bounds, and the lock
    /// bound is at most the statement bound.
    ///
    /// # Errors
    ///
    /// An [`AdminConfigError`] naming the variable, never its value: a
    /// value that is not UTF-8, not a decimal integer, below or above its
    /// bounds, or a lock bound above the statement bound. The lock variable
    /// is checked first.
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, AdminConfigError> {
        let defaults = Self::default();
        let lock = millis(&lookup, LOCK_TIMEOUT_VAR, LOCK_TIMEOUT_MILLIS)?;
        let statement = millis(&lookup, STATEMENT_TIMEOUT_VAR, STATEMENT_TIMEOUT_MILLIS)?;
        let lock_timeout = lock.map_or(defaults.lock_timeout, Duration::from_millis);
        let statement_timeout = statement.map_or(defaults.statement_timeout, Duration::from_millis);
        if lock_timeout > statement_timeout {
            return Err(if lock.is_none() {
                AdminConfigError::StatementBelowLockDefault
            } else {
                AdminConfigError::LockAboveStatement
            });
        }
        Ok(Self {
            lock_timeout,
            statement_timeout,
        })
    }

    /// The `lock_timeout` of every admin write's and read's transaction (the upper
    /// bound: a stricter role or database setting wins).
    #[must_use]
    pub fn lock_timeout(&self) -> Duration {
        self.lock_timeout
    }

    /// The `statement_timeout` of every admin write's and read's transaction (the
    /// upper bound, as [`AdminTimeouts::lock_timeout`]); the statement
    /// bound of [`request_deadline`].
    #[must_use]
    pub fn statement_timeout(&self) -> Duration {
        self.statement_timeout
    }
}

/// `var` through `lookup`, in milliseconds within `bounds`; `None` when it
/// is unset or empty.
fn millis(
    lookup: &impl Fn(&str) -> Option<OsString>,
    var: &'static str,
    bounds: RangeInclusive<u64>,
) -> Result<Option<u64>, AdminConfigError> {
    let Some(value) = lookup(var).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let text = value.to_str().ok_or(AdminConfigError::NotUtf8(var))?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(AdminConfigError::NotANumber(var));
    }
    // Digits only: the one parse failure left is a number past `u64`.
    let max = *bounds.end();
    let number: u64 = text
        .parse()
        .map_err(|_| AdminConfigError::AboveRange { var, max })?;
    if number < *bounds.start() {
        return Err(AdminConfigError::BelowRange {
            var,
            min: *bounds.start(),
        });
    }
    if number > max {
        return Err(AdminConfigError::AboveRange { var, max });
    }
    Ok(Some(number))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::{ACQUIRE_TIMEOUT_VAR, DATABASE_URL_VAR, DatabaseConfig, Purpose};

    /// Parses `vars`, raw OS strings.
    fn parse(vars: &[(&str, OsString)]) -> Result<AdminTimeouts, AdminConfigError> {
        AdminTimeouts::from_lookup(|var| {
            vars.iter()
                .find(|(name, _)| *name == var)
                .map(|(_, value)| value.clone())
        })
    }

    fn text(value: &str) -> OsString {
        OsString::from(value)
    }

    fn timeouts(lock: u64, statement: u64) -> AdminTimeouts {
        AdminTimeouts {
            lock_timeout: Duration::from_millis(lock),
            statement_timeout: Duration::from_millis(statement),
        }
    }

    /// Unset or empty: 5000 and 30000, the state's defaults.
    #[test]
    fn unset_or_empty_gives_the_defaults() {
        assert_eq!(parse(&[]), Ok(timeouts(5_000, 30_000)));
        assert_eq!(
            parse(&[
                (LOCK_TIMEOUT_VAR, text("")),
                (STATEMENT_TIMEOUT_VAR, text(""))
            ]),
            Ok(timeouts(5_000, 30_000))
        );
        assert_eq!(AdminTimeouts::default(), timeouts(5_000, 30_000));
        assert_eq!(
            (
                AdminTimeouts::default().lock_timeout(),
                AdminTimeouts::default().statement_timeout()
            ),
            (DEFAULT_LOCK_TIMEOUT, DEFAULT_STATEMENT_TIMEOUT)
        );
        assert_eq!(
            (LOCK_TIMEOUT_VAR, STATEMENT_TIMEOUT_VAR),
            (
                "SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS",
                "SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS"
            )
        );
    }

    /// Each end of each range is accepted, and a lock bound equal to the
    /// statement bound.
    #[test]
    fn the_ends_of_the_ranges_are_accepted() {
        for (lock, statement) in [
            ("1", "1"),
            ("1", "300000"),
            ("60000", "60000"),
            ("60000", "300000"),
            ("1", ""),
            ("", "5000"),
            ("0000150", "0300000"),
        ] {
            let parsed = parse(&[
                (LOCK_TIMEOUT_VAR, text(lock)),
                (STATEMENT_TIMEOUT_VAR, text(statement)),
            ])
            .unwrap_or_else(|err| panic!("{lock} {statement}: {err}"));
            let number = |value: &str, default| value.parse().unwrap_or(default);
            assert_eq!(
                parsed,
                timeouts(number(lock, 5_000), number(statement, 30_000)),
                "{lock} {statement}"
            );
        }
    }

    /// Below, above, not a number, not UTF-8, and a lock bound above the
    /// statement bound are refused, each naming the variable and never
    /// repeating the value.
    #[cfg(unix)]
    #[test]
    fn bad_values_are_refused_naming_the_variable_only() {
        use AdminConfigError::*;
        use std::os::unix::ffi::OsStringExt as _;
        let raw = |bytes: &[u8]| OsString::from_vec(bytes.to_vec());
        let (lock, statement) = (LOCK_TIMEOUT_VAR, STATEMENT_TIMEOUT_VAR);
        let cases: Vec<(Vec<(&str, OsString)>, AdminConfigError)> = vec![
            (vec![(lock, text("0"))], BelowRange { var: lock, min: 1 }),
            (
                vec![(statement, text("0"))],
                BelowRange {
                    var: statement,
                    min: 1,
                },
            ),
            (
                vec![(lock, text("60001")), (statement, text("300000"))],
                AboveRange {
                    var: lock,
                    max: 60_000,
                },
            ),
            (
                vec![(statement, text("300001"))],
                AboveRange {
                    var: statement,
                    max: 300_000,
                },
            ),
            (
                vec![(statement, text("98765432109876543210987"))],
                AboveRange {
                    var: statement,
                    max: 300_000,
                },
            ),
            (vec![(lock, text("12ab"))], NotANumber(lock)),
            (vec![(lock, text("-1"))], NotANumber(lock)),
            (vec![(lock, text("+150"))], NotANumber(lock)),
            (vec![(lock, text(" 150"))], NotANumber(lock)),
            (vec![(statement, text("30000ms"))], NotANumber(statement)),
            (vec![(statement, text("1e4"))], NotANumber(statement)),
            (vec![(statement, text("3.5"))], NotANumber(statement)),
            (vec![(lock, raw(b"15\xff0"))], NotUtf8(lock)),
            (vec![(statement, raw(b"\xfe9876"))], NotUtf8(statement)),
            (
                vec![(lock, text("40000")), (statement, text("39999"))],
                LockAboveStatement,
            ),
            // The statement bound's default, 30000, bounds the lock too.
            (vec![(lock, text("30001"))], LockAboveStatement),
            // A statement bound below the lock default, with the lock
            // unset: the error names the statement variable.
            (vec![(statement, text("4999"))], StatementBelowLockDefault),
            // The lock variable is checked first.
            (
                vec![(lock, text("x")), (statement, text("0"))],
                NotANumber(lock),
            ),
        ];
        for (index, (vars, expected)) in cases.iter().enumerate() {
            let error = parse(vars).unwrap_err();
            assert_eq!(&error, expected, "case {index}");
            let message = error.to_string();
            assert!(message.starts_with(error.variable()), "{message}");
            for (_, value) in vars {
                let value = value.to_string_lossy();
                assert!(
                    !message.contains(value.as_ref()),
                    "case {index}: {message} repeats {value}"
                );
            }
            assert!(!message.contains('\u{fffd}'), "{message}");
        }
        assert_eq!(LockAboveStatement.variable(), LOCK_TIMEOUT_VAR);
        assert_eq!(StatementBelowLockDefault.variable(), STATEMENT_TIMEOUT_VAR);
        assert_eq!(
            StatementBelowLockDefault.to_string(),
            "SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS must be at least the lock bound, whose \
             default is 5000 (SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS unset): set \
             SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS to at most the statement bound too"
        );
        assert_eq!(
            LockAboveStatement.to_string(),
            "SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS must be at most the statement bound \
             (SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS, default 30000)"
        );
        assert_eq!(
            NotANumber(lock).to_string(),
            "SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS must be a whole number of milliseconds \
             (digits only)"
        );
    }

    /// The pool's acquire timeout as `DatabaseConfig` parses
    /// `SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS` (`""`: its default).
    fn acquire_timeout(secs: &str) -> Duration {
        DatabaseConfig::from_lookup(DATABASE_URL_VAR, Purpose::Runtime, |var| match var {
            DATABASE_URL_VAR => Some("postgres://localhost/skyoauth".to_owned()),
            ACQUIRE_TIMEOUT_VAR => Some(secs.to_owned()),
            _ => None,
        })
        .unwrap()
        .acquire_timeout()
    }

    /// D is the acquire timeout plus the statement bound plus 10 s: 50 s
    /// with the defaults, 610 s with both at their maximum, never below
    /// either bound, and saturating.
    #[test]
    fn the_request_deadline_adds_the_margin_to_both_bounds() {
        assert_eq!(DEADLINE_MARGIN, Duration::from_secs(10));
        let default_acquire = acquire_timeout("");
        assert_eq!(default_acquire, Duration::from_secs(10));
        let statement = parse(&[]).unwrap().statement_timeout();
        assert_eq!(
            request_deadline(default_acquire, statement),
            Duration::from_secs(50)
        );
        let max_statement = parse(&[(STATEMENT_TIMEOUT_VAR, text("300000"))])
            .unwrap()
            .statement_timeout();
        assert_eq!(
            request_deadline(acquire_timeout("300"), max_statement),
            Duration::from_secs(610)
        );
        for (acquire, statement) in [
            (1, 1),
            (1, 300_000),
            (300_000, 1),
            (10_000, 30_000),
            (300_000, 300_000),
        ] {
            let (acquire, statement) = (
                Duration::from_millis(acquire),
                Duration::from_millis(statement),
            );
            let deadline = request_deadline(acquire, statement);
            assert!(deadline > acquire && deadline > statement, "{deadline:?}");
            assert_eq!(deadline, acquire + statement + DEADLINE_MARGIN);
        }
        assert_eq!(
            request_deadline(Duration::MAX, Duration::MAX),
            Duration::MAX
        );
    }
}
