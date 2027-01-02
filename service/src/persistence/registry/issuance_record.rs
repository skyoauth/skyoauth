//! The signature issuance record (M2 WP19, part 5a;
//! `docs/proposals/issuance-log.md`; `0022`): [`record_issuance`] inserts
//! the record of one token in the finalize transaction that signs it,
//! before the token is signed. Its caller is [`crate::finalize`], which
//! nothing calls yet: the token route is a later part, and no production
//! record may be inserted until every forwarder has sealing
//! (`issuance_seal`) and delivery.
//!
//! # The record
//!
//! One row of `issuance_record` for each token: its `iat` and `exp`, the
//! `kid` of the key that signs, the claims `jti`, `tenant_id`, `grant_id`,
//! `mode`, `sub`, `act.sub` (a delegation's only) and `aud`, the policy
//! snapshot's ID, the SHA-256 of the JWS signing input, and the verified
//! GitHub run and attempt of a GitHub exchange. The claims are the
//! decision's [`Proposed`] ones, as the signer encodes them
//! ([`SigningKey::preview_sha256`](crate::signer::SigningKey::preview_sha256)):
//! in a delegation `act.sub` is the workload. The database assigns `id`;
//! `seal_sequence` and `delivered_at` are the sealer's and the forwarder's.
//!
//! # The order of [`record_issuance`]
//!
//! 1. The values, before any statement: a value the row cannot hold is
//!    [`IssuanceRecordError::Unwritable`], naming the field.
//! 2. The record's frame, before any statement: the `issuance` frame of the
//!    record, with the largest `id`, seal `sequence` and batch size
//!    ([`SEAL_BATCH`]), must fit the forwarder's 8 KiB
//!    ([`IssuanceRecordError::TooLarge`] otherwise).
//! 3. The sink: a plain read of the instance policy's
//!    `audit_sink_config_digest`, with no lock. No row, or a `NULL` digest,
//!    is [`IssuanceRecordError::NoSink`]. A digest set but not validated is
//!    an outage, which only the bound limits; the process's own sink
//!    configuration is not consulted: a replica whose start wrote a `NULL`
//!    digest stops issuance on every replica.
//! 4. The bound, over the undelivered rows (the partial indexes of `0022`)
//!    and the new row: the number is the largest `id` less the smallest,
//!    plus one, plus one for the new row (one when there is none), so gaps
//!    count; the age is the time since the smallest `issued_at`, the new
//!    row's included, by the database's statement time. Over either,
//!    [`IssuanceRecordError::Backlog`]. Concurrent transactions can each
//!    pass for the last place: there is no reservation, so the undelivered
//!    rows can exceed the bound by fewer than the finalize transactions in
//!    flight. The number is the span of the ids, so with gaps it can pass
//!    the bound while few rows are stored, until the rows below a gap are
//!    delivered.
//! 5. The insert, which returns the row's `id`. The database refuses an
//!    `iat` more than 300 seconds from its own time
//!    ([`IssuanceRecordError::Store`]). The bound is not checked again: a
//!    refusal by it, or by another check before the insert, takes no `id`,
//!    so such refusals do not widen the gaps the next check counts. A
//!    refused insert takes one, as does a transaction rolled back after
//!    its insert.
//!
//! The exchange role may read the digest and the record's `id`,
//! `issued_at` and `delivered_at`, and insert the record's claims, nothing
//! more (`exchange_privileges.sql`).
//!
//! # The canonical JSON
//!
//! [`canonical_json`] of a row is its RFC 8785 JSON: every column but
//! `seal_sequence` and `delivered_at`, every member present (`null` where
//! there is no value), the times as the audit envelope writes them (RFC
//! 3339 in UTC, six fractional digits), the digest as lowercase hex. The
//! seal event's digest hashes it, and the `issuance` frame carries it.

use std::{
    ffi::OsString,
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use skyoauth_core::{
    exchange::Proposed,
    issuance::ExchangeMode,
    opaque::{PolicyRevisionId, Seconds},
};
use sqlx::{Postgres, Transaction, postgres::types::PgInterval};

use super::{
    RegistryError,
    authority::retried,
    events::{MAX_ENVELOPE_INTEGER, in_envelope_years, push_string},
    model::since_epoch,
};

/// The most records one seal event seals
/// (`docs/proposals/issuance-log.md`, "Delivery and tamper detection"): the
/// batch size a record's frame is checked with.
pub const SEAL_BATCH: i64 = 100;

/// The longest a record's token is valid (`0022`).
const MAX_LIFETIME_MICROSECONDS: i64 = 300 * 1_000_000;

/// The longest `kid`, ID and subject the row holds, in bytes (`0022`).
const MAX_TEXT: usize = 255;

/// The longest audience the row holds, in bytes (`0022`, as
/// `resource_server.audience`).
const MAX_AUDIENCE: usize = 2048;

/// `$1` is the new row's `issued_at` and `$2` the largest age, both as
/// intervals. One row: the smallest and the largest `id` of the undelivered
/// rows, and whether the oldest `issued_at`, the new row's included, is
/// older than the largest age.
pub(crate) const BACKLOG: &str = "SELECT min(id), max(id), \
         least(min(issued_at), timestamptz 'epoch' + $1) < statement_timestamp() - $2 \
     FROM issuance_record WHERE delivered_at IS NULL";

/// The instance's sink: whether its digest is set. No row without an
/// instance policy.
const SINK: &str = "SELECT audit_sink_config_digest IS NOT NULL FROM instance_security_policy";

/// The insert of the record's claims; `$1` and `$2` are intervals since the
/// epoch. Returns the `id` the database assigned.
const INSERT: &str = "INSERT INTO issuance_record (issued_at, expires_at, kid, jti, tenant_id, \
         grant_id, mode, sub, act_sub, audience, policy_revision_id, signing_input_sha256, \
         github_run_id, github_run_attempt) \
     VALUES (timestamptz 'epoch' + $1, timestamptz 'epoch' + $2, $3, $4, $5, $6, $7, $8, $9, \
         $10, $11, $12, $13, $14) \
     RETURNING id";

/// The verified run and attempt of a GitHub exchange (T22.6), each from 1
/// to `2^53 - 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GithubRun {
    /// `run_id`.
    pub id: i64,
    /// `run_attempt`.
    pub attempt: i64,
}

/// The record of one token, as the finalize transaction knows it before
/// it signs.
pub struct NewIssuanceRecord<'a> {
    /// The decision's claims.
    pub proposed: &'a Proposed,
    /// The policy snapshot's ID, the token's `skyoauth_policy_revision`.
    pub snapshot: &'a PolicyRevisionId,
    /// The `kid` of the key that signs.
    pub kid: &'a str,
    /// The SHA-256 of the JWS signing input.
    pub signing_input_sha256: &'a [u8; 32],
    /// The GitHub run, for a GitHub exchange.
    pub github_run: Option<GithubRun>,
}

/// The largest age a bound takes (inferred), far inside what the database's
/// time arithmetic holds.
const MAX_BOUND_AGE: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// The setting of the most undelivered records ([`IssuanceBound`]).
pub const MAX_BACKLOG_RECORDS_VAR: &str = "SKYOAUTH_ISSUANCE_MAX_BACKLOG_RECORDS";

/// The setting of the oldest undelivered record's greatest age, in seconds
/// ([`IssuanceBound`]).
pub const MAX_BACKLOG_SECONDS_VAR: &str = "SKYOAUTH_ISSUANCE_MAX_BACKLOG_SECONDS";

/// A bound's setting that is not a whole number in its range. Names the
/// variable and the range, never the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuanceBoundError {
    variable: &'static str,
    most: u64,
}

impl IssuanceBoundError {
    /// The variable that was refused.
    pub fn variable(&self) -> &'static str {
        self.variable
    }
}

impl fmt::Display for IssuanceBoundError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} must be a whole number from 1 to {} (digits only)",
            self.variable, self.most
        )
    }
}

impl std::error::Error for IssuanceBoundError {}

/// `variable`'s number from 1 to `most`, `None` when unset or empty.
fn setting(
    lookup: &impl Fn(&str) -> Option<OsString>,
    variable: &'static str,
    most: u64,
) -> Result<Option<u64>, IssuanceBoundError> {
    let Some(value) = lookup(variable).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    value
        .to_str()
        .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|text| text.parse().ok())
        .filter(|number| (1..=most).contains(number))
        .map(Some)
        .ok_or(IssuanceBoundError { variable, most })
}

/// The backlog bound (`docs/proposals/issuance-log.md`, "When delivery
/// fails"): issuance is refused over either. Set in deployment
/// configuration ([`IssuanceBound::from_lookup`]), the same on every
/// replica; the defaults are the owner's (2027-01-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuanceBound {
    /// The most undelivered rows, the new one included.
    max_rows: i64,
    /// The greatest age of the oldest undelivered row.
    max_age: Duration,
}

impl IssuanceBound {
    /// A bound of `max_rows` undelivered rows, the new one included, and of
    /// `max_age` for the oldest. `None` for fewer than one row, or an age
    /// under one second or over 365 days.
    pub fn new(max_rows: i64, max_age: Duration) -> Option<Self> {
        (max_rows >= 1 && (Duration::from_secs(1)..=MAX_BOUND_AGE).contains(&max_age))
            .then_some(Self { max_rows, max_age })
    }

    /// The bound of [`MAX_BACKLOG_RECORDS_VAR`] and
    /// [`MAX_BACKLOG_SECONDS_VAR`], each the default's when unset or empty.
    ///
    /// # Errors
    ///
    /// When a set value is not a whole number in its range: 1 to
    /// `i64::MAX` records, 1 to 31,536,000 seconds (365 days).
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, IssuanceBoundError> {
        let default = Self::default();
        let records = setting(&lookup, MAX_BACKLOG_RECORDS_VAR, i64::MAX.unsigned_abs())?;
        let seconds = setting(&lookup, MAX_BACKLOG_SECONDS_VAR, MAX_BOUND_AGE.as_secs())?;
        Ok(Self {
            max_rows: records.map_or(default.max_rows, |records| {
                i64::try_from(records).unwrap_or(i64::MAX)
            }),
            max_age: seconds.map_or(default.max_age, Duration::from_secs),
        })
    }

    /// The most undelivered rows, and the greatest age of the oldest.
    pub(crate) fn limits(&self) -> (i64, Duration) {
        (self.max_rows, self.max_age)
    }

    /// Whether `records` undelivered rows, or an oldest of age `oldest`,
    /// are at half this bound or past it.
    pub(crate) fn half_reached(&self, records: i64, oldest: Duration) -> bool {
        records.saturating_mul(2) >= self.max_rows || oldest.saturating_mul(2) >= self.max_age
    }
}

impl Default for IssuanceBound {
    /// 1,000,000 rows and 24 hours.
    fn default() -> Self {
        Self {
            max_rows: 1_000_000,
            max_age: Duration::from_secs(24 * 60 * 60),
        }
    }
}

/// Which part of the bound refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backlog {
    /// The number of undelivered rows.
    Rows,
    /// The age of the oldest undelivered row.
    Age,
}

/// Why [`record_issuance`] recorded nothing. Each refuses the request as
/// unavailable, and no token is released. Its `Display` and `Debug` name
/// no value.
#[derive(Debug)]
pub enum IssuanceRecordError {
    /// A value the row cannot hold, its field named; no statement ran.
    Unwritable(&'static str),
    /// The record's frame could exceed the forwarder's 8 KiB; no statement
    /// ran.
    TooLarge,
    /// No sink is configured: no instance policy, or no sink digest.
    NoSink,
    /// The backlog is over the bound.
    Backlog(Backlog),
    /// A statement failed: [`IssuanceRecordError::is_retry`] means run the
    /// whole transaction again, anything else is a store failure.
    Store(RegistryError),
}

impl IssuanceRecordError {
    /// Whether the caller runs the whole transaction again.
    pub fn is_retry(&self) -> bool {
        match self {
            Self::Store(err) => retried(err),
            _ => false,
        }
    }
}

impl fmt::Display for IssuanceRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unwritable(field) => {
                write!(f, "the issuance record's {field} cannot be stored")
            }
            Self::TooLarge => f.write_str("the issuance record would not fit its frame"),
            Self::NoSink => f.write_str("no audit sink is configured"),
            Self::Backlog(Backlog::Rows) => {
                f.write_str("the undelivered issuance records are over the row bound")
            }
            Self::Backlog(Backlog::Age) => {
                f.write_str("the oldest undelivered issuance record is over the age bound")
            }
            Self::Store(err) => write!(f, "the issuance record could not be stored: {err}"),
        }
    }
}

impl std::error::Error for IssuanceRecordError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(err) => Some(err),
            _ => None,
        }
    }
}

impl From<sqlx::Error> for IssuanceRecordError {
    fn from(err: sqlx::Error) -> Self {
        Self::Store(err.into())
    }
}

/// One row of `issuance_record` but `seal_sequence` and `delivered_at`, as
/// [`canonical_json`] covers it. Times are microseconds since the Unix
/// epoch, in the years `0000` to `9999`.
pub(crate) struct RecordColumns<'a> {
    pub(crate) id: i64,
    pub(crate) issued_at: i64,
    pub(crate) expires_at: i64,
    pub(crate) kid: &'a str,
    pub(crate) jti: &'a str,
    pub(crate) tenant_id: &'a str,
    pub(crate) grant_id: &'a str,
    pub(crate) mode: &'a str,
    pub(crate) sub: &'a str,
    pub(crate) act_sub: Option<&'a str>,
    pub(crate) audience: &'a str,
    pub(crate) policy_revision_id: &'a str,
    pub(crate) signing_input_sha256: &'a [u8; 32],
    pub(crate) github_run: Option<GithubRun>,
}

/// The canonical JSON (RFC 8785) of `row` (see the module docs), or `None`
/// for a time outside the years `0000` to `9999` or an integer outside
/// `-(2^53 - 1)` to `2^53 - 1`. The members are all ASCII, so byte order is
/// JCS order.
pub(crate) fn canonical_json(row: &RecordColumns<'_>) -> Option<String> {
    let integer = |value: i64| {
        (-MAX_ENVELOPE_INTEGER..=MAX_ENVELOPE_INTEGER)
            .contains(&value)
            .then(|| value.to_string())
    };
    let time = |microseconds: i64| {
        in_envelope_years(microseconds).then(|| super::events::rfc3339_microseconds(microseconds))
    };
    let mut out = String::with_capacity(512);
    let member = |out: &mut String, name: &str| {
        out.push(if out.is_empty() { '{' } else { ',' });
        push_string(out, name);
        out.push(':');
    };
    let string = |out: &mut String, value: Option<&str>| match value {
        Some(value) => push_string(out, value),
        None => out.push_str("null"),
    };
    member(&mut out, "act_sub");
    string(&mut out, row.act_sub);
    member(&mut out, "audience");
    string(&mut out, Some(row.audience));
    member(&mut out, "expires_at");
    string(&mut out, Some(&time(row.expires_at)?));
    member(&mut out, "github_run_attempt");
    match row.github_run {
        Some(run) => out.push_str(&integer(run.attempt)?),
        None => out.push_str("null"),
    }
    member(&mut out, "github_run_id");
    match row.github_run {
        Some(run) => out.push_str(&integer(run.id)?),
        None => out.push_str("null"),
    }
    member(&mut out, "grant_id");
    string(&mut out, Some(row.grant_id));
    member(&mut out, "id");
    out.push_str(&integer(row.id)?);
    member(&mut out, "issued_at");
    string(&mut out, Some(&time(row.issued_at)?));
    member(&mut out, "jti");
    string(&mut out, Some(row.jti));
    member(&mut out, "kid");
    string(&mut out, Some(row.kid));
    member(&mut out, "mode");
    string(&mut out, Some(row.mode));
    member(&mut out, "policy_revision_id");
    string(&mut out, Some(row.policy_revision_id));
    member(&mut out, "signing_input_sha256");
    string(
        &mut out,
        Some(&crate::audit_sink::hex(row.signing_input_sha256)),
    );
    member(&mut out, "sub");
    string(&mut out, Some(row.sub));
    member(&mut out, "tenant_id");
    string(&mut out, Some(row.tenant_id));
    out.push('}');
    Some(out)
}

/// `bytes` as the text of `field`: UTF-8, not empty, no NUL, at most
/// `limit` bytes.
fn text<'a>(
    bytes: &'a [u8],
    field: &'static str,
    limit: usize,
) -> Result<&'a str, IssuanceRecordError> {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.is_empty() && text.len() <= limit && !text.contains('\0') => Ok(text),
        _ => Err(IssuanceRecordError::Unwritable(field)),
    }
}

/// `seconds` since the epoch in microseconds, in the years `0000` to
/// `9999`.
fn microseconds(seconds: &Seconds, field: &'static str) -> Result<i64, IssuanceRecordError> {
    seconds
        .0
        .checked_mul(1_000_000)
        .filter(|&microseconds| in_envelope_years(microseconds))
        .ok_or(IssuanceRecordError::Unwritable(field))
}

/// The time `microseconds` since the epoch, which [`microseconds`] bounded.
pub(super) fn time_of(microseconds: i64) -> SystemTime {
    let offset = Duration::from_micros(microseconds.unsigned_abs());
    if microseconds < 0 {
        UNIX_EPOCH - offset
    } else {
        UNIX_EPOCH + offset
    }
}

/// The columns of `record`, with `id` as the row's `id`, checked as the
/// module docs say (step 1).
fn columns<'a>(
    record: &'a NewIssuanceRecord<'a>,
    id: i64,
) -> Result<RecordColumns<'a>, IssuanceRecordError> {
    let proposed = record.proposed;
    let issued_at = microseconds(&proposed.iat, "iat")?;
    let expires_at = microseconds(&proposed.exp, "exp")?;
    if expires_at <= issued_at || expires_at - issued_at > MAX_LIFETIME_MICROSECONDS {
        return Err(IssuanceRecordError::Unwritable("exp"));
    }
    let (mode, act_sub) = match proposed.mode {
        ExchangeMode::Direct => ("direct", None),
        ExchangeMode::Delegation => (
            "delegation",
            Some(text(&proposed.workload.bytes, "act.sub", MAX_TEXT)?),
        ),
    };
    if let Some(run) = record.github_run {
        let range = 1..=MAX_ENVELOPE_INTEGER;
        if !range.contains(&run.id) || !range.contains(&run.attempt) {
            return Err(IssuanceRecordError::Unwritable("github_run"));
        }
    }
    Ok(RecordColumns {
        id,
        issued_at,
        expires_at,
        kid: text(record.kid.as_bytes(), "kid", MAX_TEXT)?,
        jti: text(&proposed.jti.bytes, "jti", MAX_TEXT)?,
        tenant_id: text(&proposed.tenant.bytes, "tenant", MAX_TEXT)?,
        grant_id: text(&proposed.grant.bytes, "grant", MAX_TEXT)?,
        mode,
        sub: text(&proposed.sub.bytes, "sub", MAX_TEXT)?,
        act_sub,
        audience: text(&proposed.aud.bytes, "aud", MAX_AUDIENCE)?,
        policy_revision_id: text(&record.snapshot.bytes, "policy_revision", MAX_TEXT)?,
        signing_input_sha256: record.signing_input_sha256,
        github_run: record.github_run,
    })
}

/// Records `record` in `transaction`, the finalize transaction that will
/// sign its token, under `bound` (see the module docs for the order of its
/// checks), and returns the row's `id`.
///
/// # Errors
///
/// On any `Err` the caller rolls the transaction back.
///
/// [`IssuanceRecordError::is_retry`] says whether to run the transaction
/// again: a serialization failure, a deadlock, `lock_not_available`
/// (`55P03`) or `query_canceled` (`57014`).
/// [`IssuanceRecordError::Store`] with [`RegistryError::Guard`]: the
/// insert's trigger refused the times, which from this writer means `iat`
/// is outside the database's 300 seconds, a skew between the application's
/// and the database's clocks. The other variants as their docs say.
pub async fn record_issuance(
    transaction: &mut Transaction<'_, Postgres>,
    record: &NewIssuanceRecord<'_>,
    bound: IssuanceBound,
) -> Result<i64, IssuanceRecordError> {
    let row = columns(record, MAX_ENVELOPE_INTEGER)?;
    let json = canonical_json(&row).ok_or(IssuanceRecordError::Unwritable("record"))?;
    let issued_at = time_of(row.issued_at);
    crate::audit_sink::issuance_frame(&json, issued_at, MAX_ENVELOPE_INTEGER, SEAL_BATCH)
        .map_err(|_| IssuanceRecordError::TooLarge)?;
    let configured: Option<bool> = sqlx::query_scalar(SINK)
        .fetch_optional(&mut **transaction)
        .await?;
    if configured != Some(true) {
        return Err(IssuanceRecordError::NoSink);
    }
    let max_age = PgInterval {
        months: 0,
        days: 0,
        microseconds: i64::try_from(bound.max_age.as_micros()).unwrap_or(i64::MAX),
    };
    let (smallest, largest, too_old): (Option<i64>, Option<i64>, bool) = sqlx::query_as(BACKLOG)
        .bind(since_epoch(issued_at)?)
        .bind(max_age)
        .fetch_one(&mut **transaction)
        .await?;
    let rows = match (smallest, largest) {
        (Some(smallest), Some(largest)) => i128::from(largest) - i128::from(smallest) + 2,
        _ => 1,
    };
    let most = i128::from(bound.max_rows);
    if rows > most {
        return Err(IssuanceRecordError::Backlog(Backlog::Rows));
    }
    if too_old {
        return Err(IssuanceRecordError::Backlog(Backlog::Age));
    }
    let id: i64 = sqlx::query_scalar(INSERT)
        .bind(since_epoch(issued_at)?)
        .bind(since_epoch(time_of(row.expires_at))?)
        .bind(row.kid)
        .bind(row.jti)
        .bind(row.tenant_id)
        .bind(row.grant_id)
        .bind(row.mode)
        .bind(row.sub)
        .bind(row.act_sub)
        .bind(row.audience)
        .bind(row.policy_revision_id)
        .bind(row.signing_input_sha256.as_slice())
        .bind(row.github_run.map(|run| run.id))
        .bind(row.github_run.map(|run| run.attempt))
        .fetch_one(&mut **transaction)
        .await?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use std::marker::PhantomData;

    use skyoauth_core::{
        issuance::Allowlist,
        opaque::{Opaque, Seconds},
    };

    use super::*;

    fn opaque<Kind>(text: &str) -> Opaque<Kind> {
        Opaque {
            bytes: text.as_bytes().to_vec(),
            kind: PhantomData,
        }
    }

    fn proposed(mode: ExchangeMode) -> Proposed {
        Proposed {
            tenant: opaque("ten_a"),
            grant: opaque("grn_a"),
            mode,
            workload: opaque("prn_w"),
            service: None,
            sub: opaque("prn_s"),
            aud: opaque("https://api.example"),
            iat: Seconds(1_795_253_400),
            nbf: Seconds(1_795_253_400),
            exp: Seconds(1_795_253_700),
            jti: opaque("jti_1"),
            scope: Vec::new(),
            constraints: Allowlist {
                version: 1,
                dimensions: Vec::new(),
            },
        }
    }

    /// Every member is present and sorted; a direct token's `act_sub` and
    /// a run that is not GitHub's are `null`.
    #[test]
    fn the_canonical_json_has_every_member_in_order() {
        let proposed = proposed(ExchangeMode::Direct);
        let snapshot = opaque("pr_1");
        let digest = [0xab; 32];
        let record = NewIssuanceRecord {
            proposed: &proposed,
            snapshot: &snapshot,
            kid: "key-1",
            signing_input_sha256: &digest,
            github_run: None,
        };
        let json = canonical_json(&columns(&record, 7).unwrap()).unwrap();
        let hex = "ab".repeat(32);
        assert_eq!(
            json,
            format!(
                "{{\"act_sub\":null,\"audience\":\"https://api.example\",\
                 \"expires_at\":\"2026-11-21T09:35:00.000000Z\",\"github_run_attempt\":null,\
                 \"github_run_id\":null,\"grant_id\":\"grn_a\",\"id\":7,\
                 \"issued_at\":\"2026-11-21T09:30:00.000000Z\",\"jti\":\"jti_1\",\
                 \"kid\":\"key-1\",\"mode\":\"direct\",\"policy_revision_id\":\"pr_1\",\
                 \"signing_input_sha256\":\"{hex}\",\"sub\":\"prn_s\",\"tenant_id\":\"ten_a\"}}"
            )
        );
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 15);
        let delegation = super::tests::proposed(ExchangeMode::Delegation);
        let record = NewIssuanceRecord {
            proposed: &delegation,
            github_run: Some(GithubRun { id: 9, attempt: 2 }),
            ..record
        };
        let json = canonical_json(&columns(&record, MAX_ENVELOPE_INTEGER).unwrap()).unwrap();
        assert!(json.starts_with("{\"act_sub\":\"prn_w\","), "{json}");
        assert!(
            json.contains("\"github_run_attempt\":2,\"github_run_id\":9,"),
            "{json}"
        );
        assert!(json.contains("\"id\":9007199254740991,"), "{json}");
        assert!(json.contains("\"mode\":\"delegation\""), "{json}");
    }

    /// A value the row cannot hold is named, before any statement.
    #[test]
    fn a_value_the_row_cannot_hold_is_named() {
        let digest = [0; 32];
        let snapshot = opaque("pr_1");
        let check = |change: &dyn Fn(&mut Proposed), run: Option<GithubRun>, kid: &str| {
            let mut proposed = proposed(ExchangeMode::Delegation);
            change(&mut proposed);
            let record = NewIssuanceRecord {
                proposed: &proposed,
                snapshot: &snapshot,
                kid,
                signing_input_sha256: &digest,
                github_run: run,
            };
            match columns(&record, 1) {
                Ok(_) => None,
                Err(IssuanceRecordError::Unwritable(field)) => Some(field),
                Err(other) => panic!("{other}"),
            }
        };
        assert_eq!(check(&|_| {}, None, "k"), None);
        assert_eq!(check(&|p| p.jti = opaque(""), None, "k"), Some("jti"));
        assert_eq!(check(&|p| p.sub.bytes = vec![0xff], None, "k"), Some("sub"));
        assert_eq!(
            check(&|p| p.tenant = opaque("a\0b"), None, "k"),
            Some("tenant")
        );
        assert_eq!(
            check(&|p| p.grant = opaque(&"g".repeat(256)), None, "k"),
            Some("grant")
        );
        assert_eq!(
            check(&|p| p.aud = opaque(&"a".repeat(2048)), None, "k"),
            None
        );
        assert_eq!(
            check(&|p| p.aud = opaque(&"a".repeat(2049)), None, "k"),
            Some("aud")
        );
        assert_eq!(
            check(&|p| p.workload = opaque(""), None, "k"),
            Some("act.sub")
        );
        assert_eq!(check(&|_| {}, None, ""), Some("kid"));
        assert_eq!(check(&|p| p.exp = Seconds(p.iat.0), None, "k"), Some("exp"));
        assert_eq!(check(&|p| p.exp = Seconds(p.iat.0 + 300), None, "k"), None);
        assert_eq!(
            check(&|p| p.exp = Seconds(p.iat.0 + 301), None, "k"),
            Some("exp")
        );
        assert_eq!(
            check(&|p| p.iat = Seconds(253_402_300_800), None, "k"),
            Some("iat")
        );
        assert_eq!(
            check(&|p| p.iat = Seconds(i64::MIN), None, "k"),
            Some("iat")
        );
        for run in [
            GithubRun { id: 0, attempt: 1 },
            GithubRun { id: 1, attempt: 0 },
            GithubRun {
                id: MAX_ENVELOPE_INTEGER + 1,
                attempt: 1,
            },
        ] {
            assert_eq!(check(&|_| {}, Some(run), "k"), Some("github_run"));
        }
        // A direct token has no actor to check.
        let mut direct = proposed(ExchangeMode::Direct);
        direct.workload = opaque("");
        let record = NewIssuanceRecord {
            proposed: &direct,
            snapshot: &snapshot,
            kid: "k",
            signing_input_sha256: &digest,
            github_run: None,
        };
        assert!(columns(&record, 1).unwrap().act_sub.is_none());
    }

    /// The largest record the row holds does not fit the frame: the check
    /// of step 2 is needed, and a record of ordinary size passes it.
    #[test]
    fn the_largest_record_does_not_fit_its_frame() {
        let snapshot = opaque("pr_1");
        let digest = [0; 32];
        let frame = |proposed: &Proposed| {
            let record = NewIssuanceRecord {
                proposed,
                snapshot: &snapshot,
                kid: "k",
                signing_input_sha256: &digest,
                github_run: None,
            };
            let row = columns(&record, MAX_ENVELOPE_INTEGER).unwrap();
            let json = canonical_json(&row).unwrap();
            crate::audit_sink::issuance_frame(
                &json,
                time_of(row.issued_at),
                MAX_ENVELOPE_INTEGER,
                SEAL_BATCH,
            )
        };
        let ordinary = proposed(ExchangeMode::Delegation);
        assert!(frame(&ordinary).is_ok());
        // Control characters are escaped to six bytes each.
        let mut large = proposed(ExchangeMode::Delegation);
        large.aud = opaque(&"\u{1}".repeat(2048));
        assert!(frame(&large).is_err());
    }

    /// The settings: each the default's when unset or empty, else a whole
    /// number in its range, refused naming the variable only.
    #[test]
    fn the_bound_is_read_from_its_variables() {
        let parse = |records: Option<&str>, seconds: Option<&str>| {
            IssuanceBound::from_lookup(|var| {
                match var {
                    MAX_BACKLOG_RECORDS_VAR => records,
                    MAX_BACKLOG_SECONDS_VAR => seconds,
                    _ => None,
                }
                .map(OsString::from)
            })
        };
        let of = |rows, seconds| IssuanceBound::new(rows, Duration::from_secs(seconds)).unwrap();
        assert_eq!(parse(None, None), Ok(IssuanceBound::default()));
        assert_eq!(parse(Some(""), Some("")), Ok(IssuanceBound::default()));
        assert_eq!(parse(Some("1"), None), Ok(of(1, 86_400)));
        assert_eq!(parse(None, Some("1")), Ok(of(1_000_000, 1)));
        assert_eq!(
            parse(Some("9223372036854775807"), Some("31536000")),
            Ok(of(i64::MAX, 31_536_000))
        );
        for (records, seconds, variable) in [
            (Some("0"), None, MAX_BACKLOG_RECORDS_VAR),
            (Some("+5"), None, MAX_BACKLOG_RECORDS_VAR),
            (Some("5 "), None, MAX_BACKLOG_RECORDS_VAR),
            (Some("9223372036854775808"), None, MAX_BACKLOG_RECORDS_VAR),
            (None, Some("0"), MAX_BACKLOG_SECONDS_VAR),
            (None, Some("31536001"), MAX_BACKLOG_SECONDS_VAR),
            (None, Some("1h"), MAX_BACKLOG_SECONDS_VAR),
        ] {
            let error = parse(records, seconds).unwrap_err();
            assert_eq!(error.variable(), variable);
            assert!(error.to_string().starts_with(variable), "{error}");
        }
    }

    /// Half of an age is compared whole: a one-second bound is half reached
    /// at 500 ms, not at the second after.
    #[test]
    fn half_of_the_age_bound_keeps_the_fraction_of_a_second() {
        let bound = IssuanceBound::new(1_000, Duration::from_secs(1)).unwrap();
        assert!(!bound.half_reached(1, Duration::from_micros(499_999)));
        assert!(bound.half_reached(1, Duration::from_millis(500)));
    }

    #[test]
    fn the_default_bound_is_the_owners() {
        assert_eq!(
            IssuanceBound::default(),
            IssuanceBound {
                max_rows: 1_000_000,
                max_age: Duration::from_secs(86_400),
            }
        );
        let day = Duration::from_secs(86_400);
        let second = Duration::from_secs(1);
        assert!(IssuanceBound::new(1, second).is_some());
        assert!(IssuanceBound::new(i64::MAX, MAX_BOUND_AGE).is_some());
        for (rows, age) in [
            (0, day),
            (-1, day),
            (1, Duration::ZERO),
            (1, Duration::from_millis(999)),
            (1, MAX_BOUND_AGE + second),
            (1, Duration::MAX),
        ] {
            assert_eq!(IssuanceBound::new(rows, age), None, "{rows} {age:?}");
        }
        assert!(!IssuanceRecordError::NoSink.is_retry());
        assert!(!IssuanceRecordError::Backlog(Backlog::Age).is_retry());
        assert!(
            IssuanceRecordError::Store(RegistryError::Retry(sqlx::Error::PoolTimedOut)).is_retry()
        );
    }
}
