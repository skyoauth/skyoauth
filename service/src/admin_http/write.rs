//! The request layer of the admin writes (see the module docs of
//! [`crate::admin_http`], "Writes"): the body extractor [`AdminWrite`], the
//! path and query mapping [`parameter`], the body member helper
//! [`required`], the path check [`no_nul`], the credential check
//! [`authenticate`], the transaction helpers [`begin_bounded`] (which the
//! reads share) and [`run_write`] and the response envelope [`Written`]. The routes of S4-1 (approve, cancel, reject, the
//! policy toggle) and S4-3 (the keyset version writes) are their production
//! callers; the items only a later slice calls carry an `expect(dead_code)`
//! that names it.

use std::{
    collections::BTreeSet,
    fmt,
    marker::PhantomData,
    pin::Pin,
    time::{Duration, SystemTime},
};

use axum::{
    Json,
    body::to_bytes,
    extract::{
        FromRequest, FromRequestParts, RawPathParams, Request,
        rejection::{PathRejection, QueryRejection, RawPathParamsRejection},
    },
    http::{StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use sqlx::{Postgres, Transaction};

use super::dry_run::{Preview, Previewed};
use super::operations::{bounded_read, end_read};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::ids::{IdError, IdGenerator, IdKind};
use crate::jwk::Algorithm;
use crate::operation::Clock;
use crate::persistence::registry::{RegistryError, authenticate_operator};

/// The bound of a write's body, in bytes, checked on the raw bytes before
/// any parse (inferred).
pub const WRITE_BODY_LIMIT: usize = 64 * 1024;

/// The bound of a keyset version upload's body, in bytes: room for a set
/// of [`MAX_SET_BYTES`](crate::jwk::MAX_SET_BYTES) and the request's other
/// members (inferred). The one route that takes it names it as the
/// `LIMIT` of its body extractor (see the module docs of
/// [`crate::admin_http`], "Writes").
pub const KEYSET_UPLOAD_BODY_LIMIT: usize = 128 * 1024;

/// Every transaction of a write, explicitly: the library writes run only
/// at `READ COMMITTED` (their `UnsupportedIsolation` otherwise), so the
/// level is stated rather than taken from the role's or the database's
/// default.
const BEGIN: &str = "BEGIN ISOLATION LEVEL READ COMMITTED";

/// The `lock_timeout` of every write's and read's transaction (lead decision,
/// 2026-12-12; tasks, "S7 router hardening", admin write timeouts): a write
/// that waits longer for a lock, a row another session holds and never
/// releases, say, fails with `55P03` and answers 503 `auth_unavailable`
/// with `Retry-After: 1`, having written nothing. Every `GET`'s read
/// transaction takes the same bound (S7 note, 2(c)): a read that waits
/// longer, behind a table lock, answers the same 503. The
/// [`AdminState`](super::AdminState) default and the default of
/// `SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS` ([`AdminTimeouts`](super::AdminTimeouts));
/// an upper bound only: a stricter session setting wins
/// ([`effective_bound`]).
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// The `statement_timeout` of every write's and read's transaction (as
/// [`DEFAULT_LOCK_TIMEOUT`], `SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS`): a
/// statement that runs longer, a lock wait included, fails with `57014`,
/// the same 503.
pub const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);

/// An admin transaction's `lock_timeout` and `statement_timeout`, a
/// write's or a read's ([`begin_bounded`]): for each, the minimum of the
/// session's own value (the login role's or the database's setting, which
/// apply at session start; a setting on the
/// `NOLOGIN` group role is not applied to its members, and a startup
/// option of the connection overrides a stricter role value) and the state's
/// bound, `$1` and `$2` in whole milliseconds, a session value of 0 meaning
/// "none" (the state's bound then applies): the rule of
/// [`effective_bound`]. Set for that transaction only (the third argument,
/// `is_local`): neither outlives its `COMMIT` or `ROLLBACK`, so the pooled
/// connection goes back to the pool with the role's or the database's own
/// settings. (The registry mirror sets its own timeouts and, unlike this
/// statement, still overrides a stricter session setting.)
///
/// The session's values come from `pg_show_all_settings()`, the function
/// the `pg_settings` view wraps, in the unit its `unit` column names. The
/// view is not read: a view is a relation, and PostgreSQL takes a relation
/// lock on it before evaluating either `set_config`, which could wait,
/// with both session timeouts 0, behind a conflicting catalog lock and
/// before any timeout is in force. The function is not a relation, so
/// this statement takes no relation lock of the view. It is not
/// lock-free, though: for a non-superuser the function checks the
/// visibility of restricted settings, which can take an `AccessShareLock`
/// on `pg_auth_members` when the role-membership cache is cold, so
/// conflicting catalog maintenance there (`VACUUM FULL`, `REINDEX` or
/// `LOCK TABLE` on a system catalog: operator-induced) can still hold this
/// first statement of a non-superuser connection, before either timeout
/// applies, when both session timeouts are 0. That wait is outside the
/// write timeouts and has no deadline of its own: the connection is
/// already acquired and the transaction begun, so the pool's timeouts no
/// longer apply. Once served, the request deadline bounds only how long the
/// client waits for an answer; the backend and its pool connection stay
/// occupied until the lock clears (the S7 note, 2(c)). The
/// statement requires `ms` (both settings' unit
/// on every supported PostgreSQL, 15 and later) rather than parse
/// `current_setting`, which prints a value in the largest unit that
/// divides it (`1min`). Should the unit ever differ, the statement returns
/// no row, which [`begin_bounded`] refuses as an error (500): neither a
/// write nor a read runs with a bound it could not compare.
const SET_TIMEOUTS: &str = "SELECT \
       pg_catalog.set_config('lock_timeout', \
         (CASE WHEN l.setting::bigint = 0 THEN $1::bigint \
               ELSE least(l.setting::bigint, $1::bigint) END)::text || 'ms', true), \
       pg_catalog.set_config('statement_timeout', \
         (CASE WHEN s.setting::bigint = 0 THEN $2::bigint \
               ELSE least(s.setting::bigint, $2::bigint) END)::text || 'ms', true) \
     FROM pg_catalog.pg_show_all_settings() l, pg_catalog.pg_show_all_settings() s \
     WHERE l.name = 'lock_timeout' AND l.unit = 'ms' \
       AND s.name = 'statement_timeout' AND s.unit = 'ms'";

/// The largest value either timeout takes, in milliseconds: PostgreSQL's
/// `INT_MAX`; a larger one would fail the `set_config`.
pub const MAX_TIMEOUT_MILLIS: u64 = 2_147_483_647;

/// The bound a write's transaction runs with, in milliseconds, given the
/// session's value `session_ms` (the role's or the database's setting; 0
/// is "none") and the state's bound `configured_ms`: `configured_ms` when
/// the session sets none, else the smaller of the two, so a stricter role
/// or database setting wins and a looser one is capped; always within 1
/// and [`MAX_TIMEOUT_MILLIS`] (0 would turn the timeout off).
///
/// The reference model of the transaction's statement, which applies the
/// same rule in SQL (`least`) to the values it reads from `pg_settings`;
/// the tests check both against one table.
#[must_use]
pub fn effective_bound(session_ms: u64, configured_ms: u64) -> u64 {
    let bound = match session_ms {
        0 => configured_ms,
        session => session.min(configured_ms),
    };
    bound.clamp(1, MAX_TIMEOUT_MILLIS)
}

/// `bound` as the state's bound for [`SET_TIMEOUTS`]: whole milliseconds,
/// at least 1 (0 would turn the timeout off) and at most
/// [`MAX_TIMEOUT_MILLIS`].
fn timeout_millis(bound: Duration) -> i64 {
    let millis = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX);
    // Within `i64` once clamped.
    i64::try_from(millis.clamp(1, MAX_TIMEOUT_MILLIS)).unwrap_or(i64::MAX)
}

/// Begins one admin transaction on the state's pool with `begin`, its
/// `BEGIN` statement (a write's [`BEGIN`]; a read's `BEGIN ISOLATION LEVEL
/// REPEATABLE READ, READ ONLY`, [`bounded_read`](super::operations::bounded_read)),
/// and runs [`SET_TIMEOUTS`] with the state's bounds as its first statement,
/// so that every later statement of the transaction is bounded. The
/// isolation level and access mode are part of `BEGIN`: PostgreSQL refuses
/// a `SET TRANSACTION` after the transaction's first query, which this
/// statement is.
///
/// A failure of either is the [`RegistryError`] it converts to, the
/// transaction rolled back: [`SET_TIMEOUTS`] returning no row (a unit other
/// than `ms`) is `Other(RowNotFound)`, a 500, so no admin transaction runs
/// with a bound it could not compare.
pub(super) async fn begin_bounded(
    state: &AdminState,
    begin: &'static str,
) -> Result<Transaction<'static, Postgres>, RegistryError> {
    let mut transaction = state.pool.begin_with(begin).await?;
    let timeouts = sqlx::query(SET_TIMEOUTS)
        .bind(timeout_millis(state.lock_timeout))
        .bind(timeout_millis(state.statement_timeout))
        .fetch_one(&mut *transaction)
        .await;
    if let Err(err) = timeouts {
        rollback(transaction).await;
        return Err(err.into());
    }
    Ok(transaction)
}

/// What [`AdminWrite`] asks of the router's state before it reads a body:
/// whether the peer's credential may be used. The extractor's own unit
/// tests, which have no store, implement it for `()`.
pub(super) trait CredentialCheck {
    fn check_credential(
        &self,
        peer: &AdminPeer,
    ) -> impl Future<Output = Result<(), AdminHttpError>> + Send;
}

impl CredentialCheck for AdminState {
    async fn check_credential(&self, peer: &AdminPeer) -> Result<(), AdminHttpError> {
        // Inert outside unit tests. `cfg!`, not an attribute: the source
        // guard reads this file up to its first test attribute.
        if cfg!(test) && self.reads_bodies_unchecked {
            return Ok(());
        }
        authenticate(self, peer).await
    }
}

/// A write request's verified peer and its body, `T`, or the request's
/// refusal, in this order: 401 `unauthenticated` without a peer; 400
/// `invalid_request` for the request head's faults (the first two below);
/// then the credential check of [`authenticate`], in a read transaction of
/// its own (401 for a peer outside its credential's trust anchor references
/// or without a usable credential, 503 `auth_unavailable` when the store
/// fails), so that no byte of the body is read for a credential that
/// authenticates no one, and it cannot hold a request's permit by sending
/// slowly; then the body is read, 400 for its faults. The write's
/// transaction checks the credential again.
///
/// 400 `invalid_request` answers a request that
///
/// - has a query component (`?`, an empty one included): a write takes no
///   query parameter;
/// - does not name exactly one `Content-Type` whose media type is
///   `application/json` ([`is_json_content_type`]: ASCII case-insensitive,
///   parameters such as `; charset=utf-8` allowed, and no
///   `application/*+json` such as `application/merge-patch+json`, whose
///   client would mean an omitted member as "unchanged"); it is the one
///   request header this module reads;
///
/// or a body that
///
/// - exceeds `LIMIT` bytes ([`WRITE_BODY_LIMIT`] by default), counted on
///   the raw bytes as they arrive, before any parse (not 413, so the code
///   keeps its one status);
/// - is not one JSON value;
/// - holds a NUL character in any string, a member name included, or names
///   a member twice in one object, at any depth;
/// - is not a JSON object: every write body is one, and `serde` would
///   otherwise read a struct from an array by position (`["...", 1]`);
/// - does not deserialize as `T`: a missing or unknown member, or a value
///   of the wrong type.
///
/// Unknown members are refused by `T` itself: every body type derives
/// `Deserialize` with `#[serde(deny_unknown_fields)]`, at every level. A
/// read-only member is unknown to the body type that leaves it out. A
/// missing member is refused by `T` too, a nullable one included: every
/// `Option` member of a body type takes
/// `#[serde(deserialize_with = "required")]` ([`required`]) unless the
/// contract names it optional, so that an omitted member is never read as
/// `null` (a `PATCH` that leaves out `ca_bundle_ref` must not clear it).
///
/// As a [`FromRequest`] extractor it is a handler's last argument; it
/// extracts the [`AdminPeer`] itself, so a write handler takes no separate
/// peer argument and cannot read the body before the peer.
///
/// `axum` runs every other extractor of a handler (the head extractors)
/// before this one, so a write handler takes its path as
/// `Result<Path<_>, PathRejection>` (and a query, should one ever be
/// allowed, as `Result<Query<_>, QueryRejection>`), never a plain
/// `Path<_>` or `Query<_>`, which would refuse a malformed segment with
/// its own 400 `text/plain` before the peer is checked. The handler maps
/// the `Result` with [`parameter`], in its body, after this extractor has
/// checked the peer: 401 without one, then 400 `invalid_request`.
///
/// `R` is the handler's [`Runner`]: [`Commit`] for a write's route, the dry
/// run's ([`Dry`](super::dry_run::Dry)) for its twin under
/// `/admin/v1/dry-run/`, which this extractor hands the body marked
/// acknowledged ([`AcknowledgeWidening`]) once it parsed.
#[derive(Debug)]
pub(super) struct AdminWrite<T, const LIMIT: usize = WRITE_BODY_LIMIT, R = Commit> {
    pub(super) peer: AdminPeer,
    pub(super) body: T,
    pub(super) runner: PhantomData<fn() -> R>,
}

impl<S, T, const LIMIT: usize, R> FromRequest<S> for AdminWrite<T, LIMIT, R>
where
    S: CredentialCheck + Send + Sync,
    T: DeserializeOwned + AcknowledgeWidening + Send,
    R: Runner,
{
    type Rejection = AdminHttpError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (mut parts, body) = request.into_parts();
        let peer = AdminPeer::from_request_parts(&mut parts, state).await?;
        if parts.uri.query().is_some() || !is_json_content_type(&parts) {
            return Err(AdminHttpError::INVALID_REQUEST);
        }
        // The path's segments too, before the store: the handler has them
        // only after this extractor. A route without segments has no
        // parameters to take.
        match RawPathParams::from_request_parts(&mut parts, state).await {
            Ok(segments) => no_nul(segments.iter().map(|(_, segment)| segment))?,
            Err(RawPathParamsRejection::MissingPathParams(_)) => {}
            Err(_) => return Err(AdminHttpError::INVALID_REQUEST),
        }
        state.check_credential(&peer).await?;
        // Stops reading once the bound is passed: an oversize body is never
        // buffered whole, and never parsed.
        let Ok(bytes) = to_bytes(body, LIMIT).await else {
            return Err(AdminHttpError::INVALID_REQUEST);
        };
        let Ok(mut body) = serde_json::from_slice::<T>(&bytes) else {
            return Err(AdminHttpError::INVALID_REQUEST);
        };
        if !is_strict_json(&bytes) || !is_object(&bytes) {
            return Err(AdminHttpError::INVALID_REQUEST);
        }
        R::prepare(&mut body);
        Ok(Self {
            peer,
            body,
            runner: PhantomData,
        })
    }
}

/// A write body's `acknowledge_widening`, which a dry run sets before the
/// write runs (public-api API-164: the dry run runs the write as
/// acknowledged). Every body type an [`AdminWrite`] parses implements it,
/// so a new body does not compile without saying what it does; one without
/// the member does nothing, and still refuses the member as unknown (400),
/// since the parse comes first.
pub(super) trait AcknowledgeWidening {
    /// Marks the body acknowledged: its `acknowledge_widening`, if it has
    /// one, is `true`.
    fn acknowledge_widening(&mut self);
}

/// A body that takes no `acknowledge_widening` ([`AcknowledgeWidening`]
/// does nothing).
macro_rules! no_acknowledgement {
    ($($body:ty),+ $(,)?) => {
        $(impl $crate::admin_http::write::AcknowledgeWidening for $body {
            fn acknowledge_widening(&mut self) {}
        })+
    };
}

/// A body whose `acknowledge_widening` member ([`AcknowledgeWidening`]) is
/// set.
macro_rules! acknowledgement {
    ($($body:ty),+ $(,)?) => {
        $(impl $crate::admin_http::write::AcknowledgeWidening for $body {
            fn acknowledge_widening(&mut self) {
                self.acknowledge_widening = true;
            }
        })+
    };
}

pub(super) use {acknowledgement, no_acknowledgement};

no_acknowledgement!(RemoveBody);

/// How a write handler runs its write, chosen when the route is registered
/// (no flag at run time): [`Commit`] runs it ([`run_write`]) and answers
/// [`Written`]; the dry run's ([`Dry`](super::dry_run::Dry)) runs it and
/// rolls it back ([`run_dry_run`](super::dry_run::run_dry_run)), answering
/// what it would do. A handler generic over it is the same code on both
/// routes.
pub(super) trait Runner: Send + Sync + 'static {
    /// The answer of a write that `call` returned `Written<O, P>` for.
    type Answer<O, P>: IntoResponse + Send
    where
        O: Serialize + Send,
        P: Serialize + Send;

    /// Whether what [`Runner::run`] answers was committed: what a handler
    /// does after a write (an alert), a dry run does not do.
    const COMMITS: bool;

    /// What the body extractor does to a parsed body before the handler
    /// sees it.
    fn prepare<T: AcknowledgeWidening>(body: &mut T);

    /// Runs `call` as [`run_write`] does, the dry run reading the rows that
    /// `preview` names around it; a write ignores `preview`.
    fn run<'a, const N: usize, O, P, E, F>(
        state: &'a AdminState,
        peer: &'a AdminPeer,
        kinds: [IdKind; N],
        preview: Preview<O>,
        call: F,
    ) -> impl Future<Output = Result<Self::Answer<O, P>, AdminHttpError>> + Send + 'a
    where
        O: Serialize + Send + 'a,
        P: Previewed + Serialize + Send + 'a,
        E: fmt::Debug + Send + 'a,
        for<'e> AdminHttpError: From<&'e E>,
        F: for<'t> FnOnce(
                &'t mut Transaction<'static, Postgres>,
                WriteCall<'t, N>,
            ) -> CallFuture<'t, Result<Written<O, P>, E>>
            + Send
            + 'a;
}

/// The [`Runner`] of a write's own route: [`run_write`].
#[derive(Debug)]
pub(super) enum Commit {}

impl Runner for Commit {
    type Answer<O, P>
        = Written<O, P>
    where
        O: Serialize + Send,
        P: Serialize + Send;

    const COMMITS: bool = true;

    fn prepare<T: AcknowledgeWidening>(_: &mut T) {}

    fn run<'a, const N: usize, O, P, E, F>(
        state: &'a AdminState,
        peer: &'a AdminPeer,
        kinds: [IdKind; N],
        preview: Preview<O>,
        call: F,
    ) -> impl Future<Output = Result<Written<O, P>, AdminHttpError>> + Send + 'a
    where
        O: Serialize + Send + 'a,
        P: Previewed + Serialize + Send + 'a,
        E: fmt::Debug + Send + 'a,
        for<'e> AdminHttpError: From<&'e E>,
        F: for<'t> FnOnce(
                &'t mut Transaction<'static, Postgres>,
                WriteCall<'t, N>,
            ) -> CallFuture<'t, Result<Written<O, P>, E>>
            + Send
            + 'a,
    {
        drop(preview);
        run_write(state, peer, kinds, call)
    }
}

/// Whether `bytes`, one JSON value (checked before), is an object: its
/// first byte after JSON whitespace is `{`.
fn is_object(bytes: &[u8]) -> bool {
    bytes.trim_ascii_start().first() == Some(&b'{')
}

/// Whether the request names exactly one `Content-Type`, whose media type
/// (before any `;`) is `application/json`, compared ASCII
/// case-insensitively. Exact: not `axum`'s [`Json`] check, which also
/// takes `application/*+json` (`application/merge-patch+json`,
/// `application/problem+json`).
fn is_json_content_type(parts: &Parts) -> bool {
    let mut values = parts.headers.get_all(header::CONTENT_TYPE).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    let media_type = value.split(';').next().unwrap_or_default().trim();
    media_type.eq_ignore_ascii_case("application/json")
}

/// The rejection of a path or query extractor that a write handler takes
/// as a `Result` (see [`AdminWrite`]): [`PathRejection`] or
/// [`QueryRejection`].
pub(super) trait ParameterRejection {}

impl ParameterRejection for PathRejection {}

impl ParameterRejection for QueryRejection {}

/// A write handler's path (or query), or 400 `invalid_request`: the
/// project's JSON error body, never the extractor's own `text/plain` one.
/// Called in the handler's body, so after [`AdminWrite`] checked the peer
/// (see there): `let Path(id) = parameter(path)?;`.
pub(super) fn parameter<P, R: ParameterRejection>(
    extracted: Result<P, R>,
) -> Result<P, AdminHttpError> {
    extracted.map_err(|_| AdminHttpError::INVALID_REQUEST)
}

/// 400 `invalid_request` when a path segment of a write holds a NUL
/// character (`%00` decoded): no stored ID holds one and PostgreSQL text
/// cannot carry it, so, as a NUL in a body string, it is refused from the
/// request's bytes, after the peer and before the store. Called with the
/// segments [`parameter`] returned.
pub(super) fn no_nul<'a>(
    segments: impl IntoIterator<Item = &'a str>,
) -> Result<(), AdminHttpError> {
    if segments.into_iter().any(|segment| segment.contains('\0')) {
        Err(AdminHttpError::INVALID_REQUEST)
    } else {
        Ok(())
    }
}

/// The body of a list-set removal, a `DELETE` of the member's path (a
/// checker's tenant, a service identity's audience): exactly
/// `{"expected_revision":<integer>}`, the revision of the set's owner. The
/// member is the path's, so a member naming it (`tenant_id`,
/// `resource_server_id`) is unknown (400), as is any other.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RemoveBody {
    pub(super) expected_revision: i64,
}

/// The `deserialize_with` of every nullable member of a write body that
/// the contract does not name optional:
/// `#[serde(deserialize_with = "required")]` on an `Option<T>` member. A
/// missing member is then refused ("missing field"), where `serde` alone
/// would read it as `None`; `null` is `None` and a value is `Some`. A
/// member the contract names optional keeps `serde`'s default (as
/// `acknowledge_widening`, `#[serde(default)]`).
pub(super) fn required<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Whether `bytes` are one JSON value with no NUL character in any string
/// or member name and no member named twice in one object.
fn is_strict_json(bytes: &[u8]) -> bool {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    Strict.deserialize(&mut deserializer).is_ok() && deserializer.end().is_ok()
}

/// The walk of [`is_strict_json`]: a visitor that keeps nothing.
#[derive(Clone, Copy)]
struct Strict;

impl Strict {
    fn string<E: de::Error>(value: &str) -> Result<(), E> {
        if value.contains('\0') {
            Err(E::custom("a string holds a NUL character"))
        } else {
            Ok(())
        }
    }
}

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
        Self::string(value)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(self)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut names = BTreeSet::new();
        while let Some(name) = map.next_key::<String>()? {
            Self::string::<A::Error>(&name)?;
            if !names.insert(name) {
                return Err(de::Error::custom("a member is named twice"));
            }
            map.next_value_seed(self)?;
        }
        Ok(())
    }
}

/// What [`run_write`] hands its call besides the transaction: the
/// authenticated identity, the IDs it generated for the call, the
/// generator itself (for the [`crate::admin`] writes, which generate their
/// own), the allowed algorithm set, the time of the request and the clock
/// it was read from (for the approve, which samples it itself, D28).
pub(super) struct WriteCall<'a, const N: usize> {
    /// The canonical public identity of the verified peer, which names a
    /// usable credential (checked in this transaction).
    pub(super) public_identity: &'a str,
    /// One new ID per [`IdKind`] the handler asked for, in its order.
    pub(super) ids: [String; N],
    /// The state's generator, for the [`crate::admin`] writes, which take
    /// their IDs from it themselves (the operator routes, S5d).
    pub(super) generator: &'a dyn IdGenerator,
    /// The state's allowed algorithm set, the one a keyset version upload
    /// was validated against before the transaction.
    pub(super) allowed: &'static [Algorithm],
    /// The state's clock, read once after the IDs.
    pub(super) now: SystemTime,
    /// The state's clock itself.
    pub(super) clock: &'a dyn Clock,
}

/// The future of a [`run_write`] (or dry run's) call, boxed: an `async` closure that
/// borrows the transaction would make the handler's future `Send` for one
/// lifetime only, which `axum` refuses. A call is
/// `|transaction, call| Box::pin(async move { ... })`.
pub(super) type CallFuture<'t, R> = Pin<Box<dyn Future<Output = R> + Send + 't>>;

/// Runs one write: the transaction of every admin write handler, after its
/// request was parsed (by [`AdminWrite`] and, through [`parameter`], the
/// handler's path, from the request's bytes alone).
///
/// 1. `BEGIN ISOLATION LEVEL READ COMMITTED` on the state's pool.
/// 2. The transaction's `lock_timeout` and `statement_timeout`, each the
///    minimum of the session's own setting and the state's bound
///    ([`DEFAULT_LOCK_TIMEOUT`] and [`DEFAULT_STATEMENT_TIMEOUT`] by
///    default; [`effective_bound`]), for that transaction only
///    ([`SET_TIMEOUTS`], through [`begin_bounded`], which the reads'
///    transactions share), before any
///    other statement: they bound every later step, the credential check
///    included (it takes no row lock, but waits for a table lock such as a
///    migration's) and every lock the library call takes (the operator,
///    policy, tenant, object, operation and audit head rows). A wait past
///    either bound fails with `55P03` or `57014`, which maps to 503
///    `auth_unavailable` with `Retry-After: 1`, and the transaction is
///    rolled back: nothing is written, whichever statement it stopped.
///    One wait may exceed them: a write of an issuer key waits for the
///    instance's authority key under timeouts of at least
///    [`KEY_WAIT_FLOOR`](crate::admin::issuer_key::KEY_WAIT_FLOOR).
/// 3. The anchored check ([`AdminPeer::check_anchor`]) and then
///    [`authenticate_operator`], in that transaction: a peer whose
///    credential's `trust_anchor_ref` is not one of the trust anchor
///    references its chain verified under, and a peer that names no usable
///    credential, are 401 `unauthenticated`, the same bytes as no peer. The
///    library write's own `Unauthorized` is then a 403 only.
/// 4. One new ID of each of `kinds` from the state's generator: a failure is
///    500 `server_error` (D1: nothing written).
/// 5. `call`, with the transaction and a [`WriteCall`].
/// 6. `COMMIT` when the call returned `Ok`, `ROLLBACK` when any step
///    failed. The error maps through its family's function (the
///    `From<&E> for AdminHttpError` of `error`); a 5xx is logged with the
///    error's `Debug`, which holds no value of the request.
///
/// What a request reads before this runs in bounded read transactions of
/// its own, each ended before the request goes on (the S7 note, 2(c)):
/// [`AdminWrite`]'s [`authenticate`], and the approve's approval reads (`approvals`), ended before the plan is
/// parsed. They take no row lock, so a held row never blocks them; a table
/// lock that conflicts with a read (an `ACCESS EXCLUSIVE` one, such as a
/// migration's) holds them no longer than these bounds, the same 503 with
/// `Retry-After: 1`.
///
/// A `COMMIT` that fails with a SQLSTATE maps as the same error from any
/// other step would ([`RegistryError::from`], then
/// [`from_registry`](super::from_registry); [`commit_failed`]). A `40001`
/// or `40P01`, and a `55P03` or `57014` (step 2's timeouts), from any step
/// or from the `COMMIT`, is therefore 503 with
/// `Retry-After: 1`: the server rolled back, a retry of the whole request
/// may succeed, and the server never retries it itself. Any other SQLSTATE
/// but one of class 08 or `57P0x` was answered by the server, which rolled
/// back: a deferred constraint maps as its family says, an unknown SQLSTATE
/// is 500. The outcome is unknown, and the answer 503 `auth_unavailable`
/// without `Retry-After`, only for a `COMMIT` that fails with no SQLSTATE
/// (an I/O failure, a closed connection) or with one of class 08
/// (`connection_exception`) or `57P0x` (a shutdown), which
/// [`from_registry`](super::from_registry) maps to that 503 as it does
/// before `COMMIT`. The client reads before it writes again, as after every
/// 503 without `Retry-After` to a write (public-api API-162).
pub(super) async fn run_write<const N: usize, T, E>(
    state: &AdminState,
    peer: &AdminPeer,
    kinds: [IdKind; N],
    call: impl for<'t> FnOnce(
        &'t mut Transaction<'static, Postgres>,
        WriteCall<'t, N>,
    ) -> CallFuture<'t, Result<T, E>>,
) -> Result<T, AdminHttpError>
where
    E: fmt::Debug,
    for<'e> AdminHttpError: From<&'e E>,
{
    let (mut transaction, input) = open_write(state, peer, kinds, state.ids.as_ref()).await?;
    match call(&mut transaction, input).await {
        Ok(value) => match transaction.commit().await {
            Ok(()) => Ok(value),
            Err(err) => Err(commit_failed(err)),
        },
        Err(err) => {
            rollback(transaction).await;
            Err(failed(&err))
        }
    }
}

/// [`run_write`]'s steps 1 to 4, which a dry run
/// ([`run_dry_run`](super::dry_run::run_dry_run)) takes too, so that the two
/// cannot differ before the write: the write's transaction and the
/// [`WriteCall`], with IDs from `generator`. A refusal rolls the transaction
/// back.
pub(super) async fn open_write<'a, const N: usize>(
    state: &'a AdminState,
    peer: &'a AdminPeer,
    kinds: [IdKind; N],
    generator: &'a dyn IdGenerator,
) -> Result<(Transaction<'static, Postgres>, WriteCall<'a, N>), AdminHttpError> {
    // Steps 1 and 2: never a write with no bound set.
    let mut transaction = match begin_bounded(state, BEGIN).await {
        Ok(transaction) => transaction,
        Err(err) => return Err(failed::<RegistryError>(&err)),
    };
    // Step 3: the anchor first, then the credential. A read's transaction
    // runs the same check in `bounded_read`; a write's is not a read's
    // (`READ COMMITTED`, not `READ ONLY`) and is rolled back before the
    // answer, so it checks here.
    if let Err(err) = peer.check_anchor(&mut transaction).await {
        rollback(transaction).await;
        return Err(err);
    }
    match authenticate_operator(&mut *transaction, peer.public_identity()).await {
        Ok(true) => {}
        Ok(false) => {
            rollback(transaction).await;
            return Err(AdminHttpError::UNAUTHENTICATED);
        }
        Err(err) => {
            rollback(transaction).await;
            return Err(failed::<RegistryError>(&err));
        }
    }
    let ids = match new_ids(generator, kinds) {
        Ok(ids) => ids,
        Err(err) => {
            rollback(transaction).await;
            return Err(failed::<IdError>(&err));
        }
    };
    let input = WriteCall {
        public_identity: peer.public_identity(),
        ids,
        generator,
        allowed: state.allowed,
        now: state.clock.now(),
        clock: state.clock.as_ref(),
    };
    Ok((transaction, input))
}

/// [`run_write`]'s credential check (its step 3) before the write's
/// transaction, in a read transaction of its own
/// ([`bounded_read`](super::operations::bounded_read): `REPEATABLE READ`,
/// `READ ONLY`, the state's timeouts set first, as every `GET`'s). The
/// transaction is ended before this returns only once the credential check
/// has answered (its `COMMIT`, for a usable credential and for one that
/// authenticates no one) or failed (its `ROLLBACK`, awaited). A refusal of
/// the anchored check (in `bounded_read`) is returned at once and the
/// transaction, which wrote nothing, rolls back as it drops: its `ROLLBACK`
/// may still be running after the error is returned. The anchored check
/// ([`AdminPeer::check_anchor`], run by `bounded_read`) first, then the
/// credential, 401 `unauthenticated` for a peer whose
/// credential's `trust_anchor_ref` is not one of its references and for a
/// peer that names no usable credential, the bytes of no peer; a store
/// failure maps as
/// [`RegistryError`], a wait past either bound (`55P03`, `57014`, behind a
/// table lock: the check takes no row lock) being 503 `auth_unavailable`
/// with `Retry-After: 1`, as nothing was written (the S7 note, 2(c)).
/// [`AdminWrite`] runs it before it reads a body, so a credential that
/// authenticates no one has no body read, no refusal of its bytes, and
/// none of the work a handler does before its transaction (the approve's
/// reads and parse, a keyset version upload's validation). [`run_write`]
/// checks again in its transaction.
pub(super) async fn authenticate(
    state: &AdminState,
    peer: &AdminPeer,
) -> Result<(), AdminHttpError> {
    // Nothing is written by or after a check that failed, so its 503 is
    // always one a retry may follow.
    check_in_read(state, peer)
        .await
        .map_err(AdminHttpError::retryable_if_unavailable)
}

/// [`authenticate`], with the errors as every read maps them.
async fn check_in_read(state: &AdminState, peer: &AdminPeer) -> Result<(), AdminHttpError> {
    // The anchor (in `bounded_read`) first, then the credential.
    let mut transaction = bounded_read(state, peer).await?;
    match authenticate_operator(&mut *transaction, peer.public_identity()).await {
        Ok(usable) => {
            end_read(transaction).await?;
            if usable {
                Ok(())
            } else {
                Err(AdminHttpError::UNAUTHENTICATED)
            }
        }
        Err(err) => {
            rollback(transaction).await;
            Err(failed::<RegistryError>(&err))
        }
    }
}

/// One new ID of each kind, or the first failure (after which no other ID
/// is asked for).
fn new_ids<const N: usize>(
    generator: &dyn IdGenerator,
    kinds: [IdKind; N],
) -> Result<[String; N], IdError> {
    let mut failure = None;
    let ids = kinds.map(|kind| {
        if failure.is_some() {
            return String::new();
        }
        generator.new_id(kind).unwrap_or_else(|err| {
            failure = Some(err);
            String::new()
        })
    });
    match failure {
        Some(err) => Err(err),
        None => Ok(ids),
    }
}

/// Rolls back a write that will not commit. A failed rollback is not
/// reported: the step's error says more, and the connection is discarded
/// with its transaction.
async fn rollback(transaction: Transaction<'static, Postgres>) {
    let _ = transaction.rollback().await;
}

/// The response of a write's or a read's error (a read's through
/// [`store`](super::operations::store)), logged first when it is a
/// server-side one (the error's `Debug`, which holds no value of the
/// request).
pub(super) fn failed<E>(err: &E) -> AdminHttpError
where
    E: fmt::Debug,
    for<'e> AdminHttpError: From<&'e E>,
{
    let mapped = AdminHttpError::from(err);
    if mapped.status().is_server_error() {
        tracing::warn!(error = ?err, "admin request failed");
    }
    mapped
}

/// A failed `COMMIT` after the call succeeded. With a SQLSTATE, whatever it
/// is, the error maps as [`RegistryError`] through
/// [`from_registry`](super::from_registry): a `40001` or `40P01` a
/// retryable 503, a deferred constraint as its family says, an unknown
/// SQLSTATE 500, and a class 08 or `57P0x` one, whose outcome is unknown,
/// 503 without `Retry-After`. Without one, the connection failed and the
/// outcome is unknown: 503 without `Retry-After`, answered here.
fn commit_failed(err: sqlx::Error) -> AdminHttpError {
    let answered = err
        .as_database_error()
        .is_some_and(|database| database.code().is_some());
    if answered {
        return failed(&RegistryError::from(err));
    }
    tracing::warn!(error = ?err, "admin write commit failed, outcome unknown");
    AdminHttpError::AUTH_UNAVAILABLE
}

/// A write's success: an applied create (201), an applied update (200), or
/// a pending operation (202), with the bodies
/// `{"result":"applied","object":<O>}` and
/// `{"result":"pending","operation":<P>}`. Never 204 or 304.
#[derive(Debug)]
pub(super) enum Written<O, P> {
    Created(O),
    Updated(O),
    Pending(P),
}

/// The body of a [`Written`].
#[derive(Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
enum WrittenBody<'a, O, P> {
    Applied { object: &'a O },
    Pending { operation: &'a P },
}

impl<O: Serialize, P: Serialize> IntoResponse for Written<O, P> {
    fn into_response(self) -> Response {
        let (status, body) = match &self {
            Self::Created(object) => (StatusCode::CREATED, WrittenBody::Applied { object }),
            Self::Updated(object) => (StatusCode::OK, WrittenBody::Applied { object }),
            Self::Pending(operation) => (StatusCode::ACCEPTED, WrittenBody::Pending { operation }),
        };
        (status, Json(body)).into_response()
    }
}

/// The body parser the route modules' unit tests share (in `tests`, which
/// the source scans leave out, as they do every unit test).
#[cfg(test)]
pub(super) use tests::test_body;

#[cfg(test)]
mod tests {
    /// The body parser the route modules' unit tests share.
    pub(in crate::admin_http) mod test_body {
        use axum::{
            body::Body,
            extract::{FromRequest, Request},
            http::header,
        };
        use serde::de::DeserializeOwned;

        use crate::admin_http::{
            AdminHttpError, AdminPeer,
            write::{AcknowledgeWidening, AdminWrite, WRITE_BODY_LIMIT},
        };

        /// `body` as the request layer reads a write body: a `PATCH` with a
        /// JSON content type and a peer (an Ed25519 key, as in `peer.rs`).
        pub(in crate::admin_http) async fn parse<
            T: DeserializeOwned + AcknowledgeWidening + Send,
        >(
            body: &str,
        ) -> Result<T, AdminHttpError> {
            let mut request = Request::builder()
                .method("PATCH")
                .uri("/")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_owned()))
                .unwrap();
            request.extensions_mut().insert(
                AdminPeer::from_peer_spki(
                    &[
                        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
                        0x51, 0xf4, 0x58, 0x9a, 0x4c, 0xc7, 0x8f, 0xa1, 0xb0, 0xb8, 0xb6, 0x2c,
                        0x23, 0xeb, 0x53, 0x90, 0x68, 0x97, 0x4c, 0x29, 0xee, 0x0c, 0x6a, 0x22,
                        0x94, 0x40, 0x51, 0x8d, 0x91, 0x63, 0xf0, 0xe4,
                    ],
                    [],
                )
                .unwrap(),
            );
            Ok(
                AdminWrite::<T, WRITE_BODY_LIMIT>::from_request(request, &())
                    .await?
                    .body,
            )
        }
    }

    use std::{collections::BTreeMap, sync::Arc, time::Duration};

    use axum::{
        Extension, Router,
        body::{Body, to_bytes},
        extract::{Path, Query, State},
        http::{Method, header},
        routing::{patch, post},
    };
    use serde::Deserialize;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    use tower::ServiceExt;

    use super::*;
    use crate::admin_http::dry_run::{Dry, DryAnswer, Target, run_dry_run};
    use crate::admin_http::{
        ACTION_READ_ROUTES, ADMIN_ROUTES, ADMIN_WRITE_ROUTES, ASSIGNMENT_READ_ROUTES,
        BINDING_READ_ROUTES, CHECKER_READ_ROUTES, EGRESS_READ_ROUTES, ErrorCode, GRANT_READ_ROUTES,
        IDENTITY_READ_ROUTES, INSTANCE_OPERATIONS, ISSUER_KEY_READ_ROUTES, KEYSET_READ_ROUTES,
        OPERATOR_READ_ROUTES, POLICY_READ_ROUTES, PRINCIPAL_READ_ROUTES,
        RESOURCE_SERVER_READ_ROUTES, SERVICE_READ_ROUTES, SOURCE_READ_ROUTES, TENANT_READ_ROUTES,
        admin_router, finish, routes,
    };
    use crate::operation::SystemClock;

    /// The DER `SubjectPublicKeyInfo` of an Ed25519 key (as in `peer.rs`).
    const ED25519_SPKI: [u8; 44] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x51, 0xf4, 0x58,
        0x9a, 0x4c, 0xc7, 0x8f, 0xa1, 0xb0, 0xb8, 0xb6, 0x2c, 0x23, 0xeb, 0x53, 0x90, 0x68, 0x97,
        0x4c, 0x29, 0xee, 0x0c, 0x6a, 0x22, 0x94, 0x40, 0x51, 0x8d, 0x91, 0x63, 0xf0, 0xe4,
    ];

    fn peer() -> AdminPeer {
        AdminPeer::from_peer_spki(&ED25519_SPKI, []).unwrap()
    }

    /// The test write routes: a create, an update and a delete on one path
    /// with a path parameter (mapped by [`parameter`]), an upload with the
    /// keyset upload's bound, and a create beside a read (`GET` of
    /// [`INSTANCE_OPERATIONS`]). Test-only: the production router does not
    /// have them.
    const PROBES: &str = "/admin/v1/test-probes";
    const PROBE: &str = "/admin/v1/test-probes/{probe}";
    const UPLOADS: &str = "/admin/v1/test-uploads";
    const DRY_PROBES: &str = "/admin/v1/test-dry-probes";
    const TEST_WRITE_ROUTES: [(Method, &str); 5] = [
        (Method::POST, PROBES),
        (Method::PATCH, PROBE),
        (Method::DELETE, PROBE),
        (Method::POST, UPLOADS),
        (Method::POST, INSTANCE_OPERATIONS),
    ];

    /// A write body: `name` picks what the probe's call does (see
    /// [`probe`]).
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ProbeBody {
        name: String,
        expected_revision: i64,
        #[serde(default)]
        acknowledge_widening: bool,
        #[serde(default)]
        #[expect(dead_code, reason = "only parsed")]
        tags: Vec<String>,
        #[serde(default)]
        labels: BTreeMap<String, String>,
        #[serde(default)]
        #[expect(dead_code, reason = "only parsed")]
        nested: Option<Nested>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Nested {
        #[expect(dead_code, reason = "only parsed")]
        value: String,
    }

    /// A body with nullable members: two that the contract would leave
    /// required ([`required`]) and one it names optional.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NullableBody {
        #[serde(deserialize_with = "required")]
        discovery_url: Option<String>,
        #[serde(deserialize_with = "required")]
        ca_bundle_ref: Option<Nested>,
        #[serde(default)]
        note: Option<String>,
    }

    /// The upload's body: any JSON value, as a raw JWKS.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct UploadBody {
        public_jwks: serde_json::Value,
    }

    acknowledgement!(ProbeBody);
    // Any JSON object: the body of the serve loop's unit test handlers too.
    no_acknowledgement!(NullableBody, UploadBody, serde_json::Value);

    /// What a probe's call returns.
    #[derive(Debug, Serialize)]
    struct ProbeObject {
        id: String,
        /// An ID the call asked the generator for itself.
        event_id: Option<String>,
        by: Option<String>,
        /// Seconds since the epoch.
        at: Option<u64>,
        name: String,
        acknowledge_widening: bool,
        isolation: Option<String>,
        /// The transaction's `lock_timeout` and `statement_timeout`, as
        /// `current_setting` reads them, space separated.
        timeouts: Option<String>,
        allowed: usize,
        revision: i64,
    }

    /// A pending probe.
    #[derive(Debug, Serialize)]
    struct PendingProbe {
        id: String,
        expected_revision: i64,
    }

    /// The call of a probe: inserts a `write_probe` row (see
    /// `database::Db::create`) named `body.name` with the first generated
    /// ID, and then, by name: `fail` returns an error (409), `serialize`
    /// raises a `40001`, `commit-<SQLSTATE>` queues a deferred trigger
    /// that raises that SQLSTATE at `COMMIT`, `isolation` reads the
    /// transaction's isolation level, `timeouts` its `lock_timeout` and
    /// `statement_timeout` (`timeout-millis` the same, as `pg_settings`
    /// reads them, in milliseconds), and `sleep` runs a statement of
    /// 300 ms that takes no lock.
    async fn probe(
        transaction: &mut Transaction<'static, Postgres>,
        call: WriteCall<'_, 1>,
        body: ProbeBody,
    ) -> Result<ProbeObject, RegistryError> {
        let [id] = call.ids;
        sqlx::query("INSERT INTO write_probe (id, name) VALUES ($1, $2)")
            .bind(&id)
            .bind(&body.name)
            .execute(&mut **transaction)
            .await?;
        let mut isolation = None;
        let mut timeouts = None;
        match body.name.as_str() {
            "timeouts" => {
                timeouts = Some(
                    sqlx::query_scalar(
                        "SELECT current_setting('lock_timeout') || ' ' \
                           || current_setting('statement_timeout')",
                    )
                    .fetch_one(&mut **transaction)
                    .await?,
                );
            }
            "timeout-millis" => {
                timeouts = Some(
                    sqlx::query_scalar(
                        "SELECT l.setting || ' ' || s.setting \
                         FROM pg_settings l, pg_settings s \
                         WHERE l.name = 'lock_timeout' AND s.name = 'statement_timeout'",
                    )
                    .fetch_one(&mut **transaction)
                    .await?,
                );
            }
            "sleep" => {
                sqlx::raw_sql("SELECT pg_sleep(0.3)")
                    .execute(&mut **transaction)
                    .await?;
            }
            "fail" => return Err(RegistryError::Guard),
            "serialize" => {
                sqlx::raw_sql(
                    "DO $$ BEGIN RAISE EXCEPTION 'probe' USING ERRCODE = '40001'; END $$",
                )
                .execute(&mut **transaction)
                .await?;
            }
            "isolation" => {
                isolation = Some(
                    sqlx::query_scalar("SHOW transaction_isolation")
                        .fetch_one(&mut **transaction)
                        .await?,
                );
            }
            name => {
                if let Some(code) = name.strip_prefix("commit-") {
                    sqlx::query("INSERT INTO write_probe_commit (code) VALUES ($1)")
                        .bind(code)
                        .execute(&mut **transaction)
                        .await?;
                }
            }
        }
        let event_id = call.generator.new_id(IdKind::AuditEvent).expect("an ID");
        Ok(ProbeObject {
            id,
            event_id: Some(event_id),
            by: Some(call.public_identity.to_owned()),
            at: call
                .now
                .duration_since(SystemTime::UNIX_EPOCH)
                .ok()
                .map(|at| at.as_secs()),
            name: body.name,
            acknowledge_widening: body.acknowledge_widening,
            isolation,
            timeouts,
            allowed: call.allowed.len(),
            revision: 1,
        })
    }

    async fn create_probe(
        State(state): State<AdminState>,
        write: AdminWrite<ProbeBody>,
    ) -> Result<Written<ProbeObject, PendingProbe>, AdminHttpError> {
        let AdminWrite { peer, body, .. } = write;
        let object = run_write(&state, &peer, [IdKind::TrustSource], |transaction, call| {
            Box::pin(probe(transaction, call, body))
        })
        .await?;
        Ok(Written::Created(object))
    }

    /// [`create_probe`]'s write as a dry run, with no object to read: the
    /// answer has no change, and the IDs the run generated. A transaction
    /// that is not `READ COMMITTED` fails the `isolation` probe (409). The
    /// `shows-policy` probe shows the policy as the object it created, read
    /// under the policy's `GET` authorization, which the probe's own write
    /// does not check.
    async fn dry_probe(
        State(state): State<AdminState>,
        write: AdminWrite<ProbeBody, WRITE_BODY_LIMIT, Dry>,
    ) -> Result<DryAnswer, AdminHttpError> {
        let AdminWrite { peer, body, .. } = write;
        let preview = if body.name == "shows-policy" {
            Preview::create(|_: &ProbeObject| vec![Target::Policy])
        } else {
            Preview::create(|_: &ProbeObject| Vec::new())
        };
        run_dry_run(
            &state,
            &peer,
            [IdKind::TrustSource],
            preview,
            |transaction, call| {
                Box::pin(async move {
                    let object = probe(transaction, call, body).await?;
                    match object.isolation.as_deref() {
                        None | Some("read committed") => Ok(Written::<_, ()>::Created(object)),
                        Some(_) => Err(RegistryError::Guard),
                    }
                })
            },
        )
        .await
    }

    /// Applied with `acknowledge_widening`, else pending.
    async fn update_probe(
        State(state): State<AdminState>,
        path: Result<Path<String>, PathRejection>,
        write: AdminWrite<ProbeBody>,
    ) -> Result<Written<ProbeObject, PendingProbe>, AdminHttpError> {
        let AdminWrite { peer, body, .. } = write;
        let Path(id) = parameter(path)?;
        run_write(&state, &peer, [], |transaction, call| {
            Box::pin(async move {
                sqlx::query("SELECT 1").execute(&mut **transaction).await?;
                Ok::<_, RegistryError>(if body.acknowledge_widening {
                    Written::Updated(ProbeObject {
                        id,
                        event_id: None,
                        by: None,
                        at: None,
                        name: body.name,
                        acknowledge_widening: true,
                        isolation: None,
                        timeouts: None,
                        allowed: call.allowed.len(),
                        revision: body.expected_revision + 1,
                    })
                } else {
                    Written::Pending(PendingProbe {
                        id,
                        expected_revision: body.expected_revision,
                    })
                })
            })
        })
        .await
    }

    async fn upload(
        State(state): State<AdminState>,
        write: AdminWrite<UploadBody, KEYSET_UPLOAD_BODY_LIMIT>,
    ) -> Result<Written<usize, ()>, AdminHttpError> {
        let AdminWrite { peer, body, .. } = write;
        let size = body.public_jwks.to_string().len();
        run_write(&state, &peer, [], |_, _| {
            Box::pin(async move { Ok::<_, RegistryError>(size) })
        })
        .await?;
        Ok(Written::Created(size))
    }

    /// The production routes and the test write routes, as
    /// [`admin_router`] finishes them.
    fn test_router(state: AdminState) -> Router {
        let writes = Router::new()
            .route(PROBES, post(create_probe))
            .route(PROBE, patch(update_probe).delete(update_probe))
            .route(UPLOADS, post(upload))
            .route(DRY_PROBES, post(dry_probe))
            .route(INSTANCE_OPERATIONS, post(create_probe));
        finish(routes().merge(writes), state)
    }

    impl CredentialCheck for () {
        async fn check_credential(&self, _: &AdminPeer) -> Result<(), AdminHttpError> {
            Ok(())
        }
    }

    /// [`state`] whose extractor reads a body without the credential check,
    /// for the tests of the refusals of a request's bytes, which need no
    /// store.
    fn unchecked_state() -> AdminState {
        AdminState {
            reads_bodies_unchecked: true,
            ..state()
        }
    }

    /// A pool that never connects: these tests never reach the store, or
    /// reach it as an outage (503).
    fn state() -> AdminState {
        let options = PgConnectOptions::new().host("127.0.0.1").port(1);
        let pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(500))
            .connect_lazy_with(options);
        AdminState::new(pool, Arc::new(SystemClock))
    }

    fn request(
        method: &Method,
        path: &str,
        content_type: Option<&str>,
        body: impl Into<Body>,
        peer: Option<AdminPeer>,
    ) -> Request {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(content_type) = content_type {
            builder = builder.header(header::CONTENT_TYPE, content_type);
        }
        let mut request = builder.body(body.into()).unwrap();
        if let Some(peer) = peer {
            request.extensions_mut().insert(peer);
        }
        request
    }

    fn json(body: impl Into<Body>) -> Request {
        request(
            &Method::POST,
            "/",
            Some("application/json"),
            body,
            Some(peer()),
        )
    }

    async fn extract<T: DeserializeOwned + AcknowledgeWidening + Send, const LIMIT: usize>(
        request: Request,
    ) -> Result<AdminWrite<T, LIMIT>, AdminHttpError> {
        AdminWrite::<T, LIMIT>::from_request(request, &()).await
    }

    async fn probe_body(request: Request) -> Result<ProbeBody, AdminHttpError> {
        Ok(extract::<ProbeBody, WRITE_BODY_LIMIT>(request).await?.body)
    }

    /// A probe body of exactly `size` bytes.
    fn probe_of_size(size: usize) -> String {
        let empty = r#"{"name":"","expected_revision":1}"#;
        let pad = "a".repeat(size - empty.len());
        let body = format!(r#"{{"name":"{pad}","expected_revision":1}}"#);
        assert_eq!(body.len(), size);
        body
    }

    /// An upload body of exactly `size` bytes.
    fn upload_of_size(size: usize) -> String {
        let empty = r#"{"public_jwks":""}"#;
        let pad = "a".repeat(size - empty.len());
        let body = format!(r#"{{"public_jwks":"{pad}"}}"#);
        assert_eq!(body.len(), size);
        body
    }

    /// Without a peer, the extractor is 401 whatever the body: it reads
    /// none of it.
    #[tokio::test]
    async fn without_a_peer_the_body_is_never_read() {
        for body in [
            String::new(),
            "{".to_owned(),
            r#"{"name":"\u0000","expected_revision":1}"#.to_owned(),
            probe_of_size(WRITE_BODY_LIMIT + 1),
            r#"{"name":"a","expected_revision":1}"#.to_owned(),
        ] {
            let request = request(&Method::POST, "/", Some("application/json"), body, None);
            let err = probe_body(request).await.unwrap_err();
            assert_eq!(err, AdminHttpError::UNAUTHENTICATED);
        }
        let ok = probe_body(json(r#"{"name":"a","expected_revision":1}"#))
            .await
            .unwrap();
        assert_eq!(ok.name, "a");
    }

    /// The bound is on the raw bytes: exactly the bound is read and
    /// parsed, one byte more is 400 (not 413); the upload's bound is its
    /// own.
    #[tokio::test]
    async fn the_body_is_bounded_on_its_raw_bytes() {
        assert_eq!(WRITE_BODY_LIMIT, 64 * 1024);
        assert_eq!(KEYSET_UPLOAD_BODY_LIMIT, 128 * 1024);
        let at = probe_body(json(probe_of_size(WRITE_BODY_LIMIT))).await;
        assert_eq!(at.unwrap().name.len(), WRITE_BODY_LIMIT - 33);
        let over = probe_body(json(probe_of_size(WRITE_BODY_LIMIT + 1))).await;
        assert_eq!(over.unwrap_err(), AdminHttpError::INVALID_REQUEST);
        // Whitespace counts: the bound is not on the parsed value.
        let padded = format!(
            "{}{}",
            r#"{"name":"a","expected_revision":1}"#,
            " ".repeat(WRITE_BODY_LIMIT)
        );
        assert_eq!(
            probe_body(json(padded)).await.unwrap_err(),
            AdminHttpError::INVALID_REQUEST
        );

        let upload =
            |size| extract::<UploadBody, KEYSET_UPLOAD_BODY_LIMIT>(json(upload_of_size(size)));
        assert!(upload(KEYSET_UPLOAD_BODY_LIMIT).await.is_ok());
        assert!(upload(WRITE_BODY_LIMIT + 1).await.is_ok());
        assert_eq!(
            upload(KEYSET_UPLOAD_BODY_LIMIT + 1).await.unwrap_err(),
            AdminHttpError::INVALID_REQUEST
        );
        // The default bound refuses what the upload's accepts.
        let default =
            extract::<UploadBody, WRITE_BODY_LIMIT>(json(upload_of_size(WRITE_BODY_LIMIT + 1)))
                .await;
        assert_eq!(default.unwrap_err(), AdminHttpError::INVALID_REQUEST);
    }

    /// A body that is not one `application/json` value is 400.
    #[tokio::test]
    async fn a_body_that_is_not_json_is_400() {
        let valid = r#"{"name":"a","expected_revision":1}"#;
        for content_type in [
            None,
            Some("text/plain"),
            Some("application/x-www-form-urlencoded"),
            Some("application/jsonx"),
            Some("json"),
            // `axum`'s `Json` takes these; a write does not (exact media
            // type).
            Some("application/merge-patch+json"),
            Some("application/problem+json"),
            Some("application/json-patch+json"),
            Some("application/json, text/plain"),
            Some(""),
        ] {
            let request = request(&Method::POST, "/", content_type, valid, Some(peer()));
            assert_eq!(
                probe_body(request).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{content_type:?}"
            );
        }
        for content_type in [
            "application/json",
            "application/json; charset=utf-8",
            "application/json;charset=UTF-8",
            "application/json ; charset=utf-8",
            "Application/JSON",
        ] {
            let request = request(&Method::POST, "/", Some(content_type), valid, Some(peer()));
            assert!(probe_body(request).await.is_ok(), "{content_type}");
        }
        // Two `Content-Type` headers, even both `application/json`.
        let mut twice = json(valid);
        twice.headers_mut().append(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        );
        assert_eq!(
            probe_body(twice).await.unwrap_err(),
            AdminHttpError::INVALID_REQUEST
        );
        for body in [
            "",
            " ",
            "{",
            "nul",
            "{}{}",
            r#"{"name":"a","expected_revision":1} {}"#,
            r#"{"name":"a","expected_revision":1,}"#,
            "{\"name\":\"a\u{0}\",\"expected_revision\":1}",
            "\u{FEFF}{\"name\":\"a\",\"expected_revision\":1}",
        ] {
            assert_eq!(
                probe_body(json(body)).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body:?}"
            );
        }
        // Invalid UTF-8 inside a string.
        let mut bytes = br#"{"name":"a","expected_revision":1}"#.to_vec();
        bytes[9] = 0xff;
        assert_eq!(
            probe_body(json(bytes)).await.unwrap_err(),
            AdminHttpError::INVALID_REQUEST
        );
    }

    /// A NUL character in any string, a member name included, at any
    /// depth, is 400; an escaped backslash before `u0000` is no NUL.
    #[tokio::test]
    async fn a_nul_in_any_string_is_400() {
        for body in [
            r#"{"name":"\u0000","expected_revision":1}"#,
            r#"{"name":"a\u0000b","expected_revision":1}"#,
            r#"{"name":"a","expected_revision":1,"tags":["x","\u0000"]}"#,
            r#"{"name":"a","expected_revision":1,"labels":{"k\u0000":"v"}}"#,
            r#"{"name":"a","expected_revision":1,"labels":{"k":"\u0000"}}"#,
            r#"{"name":"a","expected_revision":1,"nested":{"value":"\u0000"}}"#,
        ] {
            assert_eq!(
                probe_body(json(body)).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        for body in [
            r#"{"public_jwks":{"keys":[{"kid":"\u0000"}]}}"#,
            r#"{"public_jwks":{"keys":[{"k\u0000":1}]}}"#,
            r#"{"public_jwks":[[["\u0000"]]]}"#,
        ] {
            let result = extract::<UploadBody, KEYSET_UPLOAD_BODY_LIMIT>(json(body)).await;
            assert_eq!(
                result.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        let escaped = r#"{"name":"\\u0000","expected_revision":1,"labels":{"\\u0000":"\\u0000"}}"#;
        let body = probe_body(json(escaped)).await.unwrap();
        assert_eq!(body.name, "\\u0000");
        assert_eq!(body.labels["\\u0000"], "\\u0000");
        assert!(
            extract::<UploadBody, KEYSET_UPLOAD_BODY_LIMIT>(json(
                r#"{"public_jwks":{"keys":[{"kid":"\\u0000"}]}}"#
            ))
            .await
            .is_ok()
        );
    }

    /// An unknown or read-only member, and a member named twice, at any
    /// depth, are 400.
    #[tokio::test]
    async fn unknown_and_repeated_members_are_400() {
        for body in [
            r#"{"name":"a","expected_revision":1,"unknown":1}"#,
            r#"{"name":"a","expected_revision":1,"id":"tsrc_1"}"#,
            r#"{"name":"a","expected_revision":1,"revision":2}"#,
            r#"{"name":"a","expected_revision":1,"Name":"a"}"#,
            r#"{"name":"a","expected_revision":1,"nested":{"value":"v","other":1}}"#,
            r#"{"name":"a","expected_revision":1,"name":"b"}"#,
            r#"{"name":"a","expected_revision":1,"expected_revision":1}"#,
            r#"{"name":"a","expected_revision":1,"labels":{"k":"v","k":"w"}}"#,
            r#"{"name":"a","expected_revision":1,"nested":{"value":"v","value":"v"}}"#,
        ] {
            assert_eq!(
                probe_body(json(body)).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        for body in [
            r#"{"public_jwks":{},"public_jwks":{}}"#,
            r#"{"public_jwks":{"keys":[{"kid":"a","kid":"b"}]}}"#,
            r#"{"public_jwks":{},"expected_revision":1}"#,
        ] {
            let result = extract::<UploadBody, KEYSET_UPLOAD_BODY_LIMIT>(json(body)).await;
            assert_eq!(
                result.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        let body = probe_body(json(
            r#"{"name":"a","expected_revision":1,"labels":{"k":"v","l":"v"},"nested":{"value":"v"}}"#,
        ))
        .await
        .unwrap();
        assert_eq!(body.labels.len(), 2);
    }

    /// A value of the wrong type, and a missing member, are 400;
    /// `acknowledge_widening` is false when absent and never implied.
    #[tokio::test]
    async fn wrong_types_are_400_and_the_flag_defaults_to_false() {
        for body in [
            r#"{"name":"a"}"#,
            r#"{"expected_revision":1}"#,
            r#"{"name":"a","expected_revision":"1"}"#,
            r#"{"name":"a","expected_revision":1.5}"#,
            r#"{"name":"a","expected_revision":9223372036854775808}"#,
            r#"{"name":"a","expected_revision":null}"#,
            r#"{"name":5,"expected_revision":1}"#,
            r#"{"name":"a","expected_revision":1,"acknowledge_widening":"true"}"#,
            r#"{"name":"a","expected_revision":1,"acknowledge_widening":1}"#,
            r#"{"name":"a","expected_revision":1,"acknowledge_widening":null}"#,
            r#"{"name":"a","expected_revision":1,"tags":"x"}"#,
            r#"[{"name":"a","expected_revision":1}]"#,
            // `serde` reads a struct from an array by position: not an
            // object, so refused before it.
            r#"["a",1]"#,
            r#" ["a",1,true]"#,
            "[]",
            r#""name""#,
            "null",
        ] {
            assert_eq!(
                probe_body(json(body)).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        let absent = probe_body(json(r#"{"name":"a","expected_revision":-1}"#))
            .await
            .unwrap();
        assert!(!absent.acknowledge_widening);
        assert_eq!(absent.expected_revision, -1);
        let set = probe_body(json(
            r#"{"name":"a","expected_revision":9223372036854775807,"acknowledge_widening":true}"#,
        ))
        .await
        .unwrap();
        assert!(set.acknowledge_widening);
        assert_eq!(set.expected_revision, i64::MAX);
    }

    /// A nullable member under [`required`] is refused when missing, `None`
    /// when `null` and `Some` with a value; an optional one is `None` when
    /// missing.
    #[tokio::test]
    async fn a_required_nullable_member_must_be_present() {
        let nullable = |body: &'static str| extract::<NullableBody, WRITE_BODY_LIMIT>(json(body));
        for body in [
            r#"{"ca_bundle_ref":null}"#,
            r#"{"discovery_url":null}"#,
            r#"{"note":"n"}"#,
            "{}",
            r#"{"discovery_url":5,"ca_bundle_ref":null}"#,
            r#"{"discovery_url":null,"ca_bundle_ref":{"other":"v"}}"#,
        ] {
            assert_eq!(
                nullable(body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        let null = nullable(r#"{"discovery_url":null,"ca_bundle_ref":null}"#)
            .await
            .unwrap()
            .body;
        assert_eq!(null.discovery_url, None);
        assert!(null.ca_bundle_ref.is_none());
        assert_eq!(null.note, None);
        let set = nullable(
            r#"{"discovery_url":"https://idp.example/","ca_bundle_ref":{"value":"v"},"note":null}"#,
        )
        .await
        .unwrap()
        .body;
        assert_eq!(set.discovery_url.as_deref(), Some("https://idp.example/"));
        assert!(set.ca_bundle_ref.is_some());
        assert_eq!(set.note, None);
        // The helper alone, on `serde_json`'s own deserializer.
        let mut empty = serde_json::Deserializer::from_str("");
        assert!(required::<_, String>(&mut empty).is_err());
        let mut null = serde_json::Deserializer::from_str("null");
        assert_eq!(required::<_, String>(&mut null).unwrap(), None);
        let mut value = serde_json::Deserializer::from_str(r#""v""#);
        assert_eq!(
            required::<_, String>(&mut value).unwrap().as_deref(),
            Some("v")
        );
    }

    /// A write takes no query: any query component, an empty one included,
    /// is 400 with a peer and 401 without one.
    #[tokio::test]
    async fn a_query_is_400_after_the_peer() {
        let valid = r#"{"name":"a","expected_revision":1}"#;
        for uri in ["/?x=1", "/?", "/?expected_revision=1", "/?name=a&name=b"] {
            let with_peer = request(
                &Method::POST,
                uri,
                Some("application/json"),
                valid,
                Some(peer()),
            );
            assert_eq!(
                probe_body(with_peer).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{uri}"
            );
            let without = request(&Method::POST, uri, Some("application/json"), valid, None);
            assert_eq!(
                probe_body(without).await.unwrap_err(),
                AdminHttpError::UNAUTHENTICATED,
                "{uri}"
            );
        }
    }

    /// [`parameter`] maps a path and a query rejection to 400
    /// `invalid_request` and passes a value through.
    #[tokio::test]
    async fn parameter_maps_both_rejections_to_400() {
        let (mut parts, ()) = Request::builder()
            .uri("/x?limit=a")
            .body(())
            .unwrap()
            .into_parts();
        // No route matched, so no path parameter: a `PathRejection`.
        let path = Path::<String>::from_request_parts(&mut parts, &()).await;
        assert_eq!(
            parameter(path).unwrap_err(),
            AdminHttpError::INVALID_REQUEST
        );
        let query = Query::<BTreeMap<String, u32>>::try_from_uri(&parts.uri);
        assert_eq!(
            parameter(query).unwrap_err(),
            AdminHttpError::INVALID_REQUEST
        );
        let uri = "/x?limit=5".parse().unwrap();
        let Query(query) = parameter(Query::<BTreeMap<String, u32>>::try_from_uri(&uri)).unwrap();
        assert_eq!(query["limit"], 5);
    }

    /// The bound holds while the body is still arriving: an oversize body
    /// that never ends is refused once the bound is passed, and a request
    /// without a peer before any of its body is read. Over a real
    /// connection, so that a refusal that waited for the whole body would
    /// time out.
    #[tokio::test]
    async fn a_refusal_does_not_wait_for_the_body() {
        async fn accept(_: AdminWrite<ProbeBody>) -> StatusCode {
            StatusCode::OK
        }
        for (with_peer, sent, expected) in [
            (true, WRITE_BODY_LIMIT + 1, "HTTP/1.1 400"),
            (false, 16, "HTTP/1.1 401"),
        ] {
            let mut router = Router::new().route("/w", post(accept));
            if with_peer {
                router = router.layer(Extension(peer()));
            }
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(axum::serve(listener, router).into_future());
            let mut stream = TcpStream::connect(address).await.unwrap();
            // A body announced at 16 MiB, of which only `sent` bytes come.
            stream
                .write_all(
                    b"POST /w HTTP/1.1\r\nhost: localhost\r\n\
                      content-type: application/json\r\ncontent-length: 16777216\r\n\r\n",
                )
                .await
                .unwrap();
            stream.write_all(&vec![b' '; sent]).await.unwrap();
            let mut status = [0; 12];
            tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut status))
                .await
                .expect("the refusal did not wait for the rest of the body")
                .unwrap();
            assert_eq!(std::str::from_utf8(&status).unwrap(), expected);
            server.abort();
        }
    }

    /// Bodies no write route accepts, whatever its body type.
    fn malformed_bodies() -> Vec<(Option<&'static str>, Vec<u8>)> {
        let json = Some("application/json");
        vec![
            (json, Vec::new()),
            (json, b"{".to_vec()),
            (json, b"[1,".to_vec()),
            (json, b"{} {}".to_vec()),
            (json, br#"{"\u0000":1}"#.to_vec()),
            (json, vec![b' '; WRITE_BODY_LIMIT + 1]),
            (json, vec![b' '; KEYSET_UPLOAD_BODY_LIMIT + 1]),
            (None, b"{}".to_vec()),
            (Some("text/plain"), b"{}".to_vec()),
        ]
    }

    const METHODS: [Method; 6] = [
        Method::GET,
        Method::HEAD,
        Method::POST,
        Method::PATCH,
        Method::PUT,
        Method::DELETE,
    ];

    fn filled(route: &str) -> String {
        route
            .replace("{tenant}", "ten_a")
            .replace("{operation}", "op_1")
            .replace("{probe}", "tsrc_1")
            .replace('{', "x")
            .replace('}', "")
    }

    /// `route` with its last parameter a segment no `String` decodes from
    /// (`%FF`, not UTF-8) and the others filled in; `None` without a
    /// parameter.
    fn with_malformed_segment(route: &str) -> Option<String> {
        let start = route.rfind('{')?;
        let end = start + route[start..].find('}')?;
        Some(filled(&format!(
            "{}%FF{}",
            &route[..start],
            &route[end + 1..]
        )))
    }

    async fn status_and_body(router: Router, request: Request) -> (StatusCode, String) {
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let status = response.status();
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    /// What a route answers with a peer, by method: its own handler for a
    /// write method that `writes` lists for it (`Some(true)`) and for the
    /// `GET` of a read of [`ADMIN_ROUTES`], [`OPERATOR_READ_ROUTES`],
    /// [`KEYSET_READ_ROUTES`], [`SOURCE_READ_ROUTES`],
    /// [`POLICY_READ_ROUTES`], [`IDENTITY_READ_ROUTES`],
    /// [`EGRESS_READ_ROUTES`], [`RESOURCE_SERVER_READ_ROUTES`],
    /// [`ASSIGNMENT_READ_ROUTES`], [`ACTION_READ_ROUTES`],
    /// [`CHECKER_READ_ROUTES`], [`TENANT_READ_ROUTES`],
    /// [`PRINCIPAL_READ_ROUTES`], [`SERVICE_READ_ROUTES`],
    /// [`BINDING_READ_ROUTES`], [`GRANT_READ_ROUTES`] or
    /// [`ISSUER_KEY_READ_ROUTES`] (`Some(false)`),
    /// the fallback (404) for any
    /// other method (`None`). Built from the tables, so a path that is a
    /// read and a write (an operator list and its create, the keyset
    /// versions read and their create, a trust source read and its write,
    /// an egress allowlist read and its write, a resource server read and
    /// its write, a tenant assignment read and its write, a resource action
    /// read and its write, a checker read and its write, a tenant's read and
    /// its update, a principal, service, binding or grant read and its
    /// writes, the
    /// policy's read and its toggle) expects both handlers.
    fn handled_by(route: &str, writes: &[(Method, &str)], method: &Method) -> Option<bool> {
        let read = ADMIN_ROUTES.contains(&route)
            || OPERATOR_READ_ROUTES.contains(&route)
            || KEYSET_READ_ROUTES.contains(&route)
            || SOURCE_READ_ROUTES.contains(&route)
            || POLICY_READ_ROUTES.contains(&route)
            || IDENTITY_READ_ROUTES.contains(&route)
            || EGRESS_READ_ROUTES.contains(&route)
            || RESOURCE_SERVER_READ_ROUTES.contains(&route)
            || ASSIGNMENT_READ_ROUTES.contains(&route)
            || ACTION_READ_ROUTES.contains(&route)
            || CHECKER_READ_ROUTES.contains(&route)
            || TENANT_READ_ROUTES.contains(&route)
            || PRINCIPAL_READ_ROUTES.contains(&route)
            || SERVICE_READ_ROUTES.contains(&route)
            || BINDING_READ_ROUTES.contains(&route)
            || GRANT_READ_ROUTES.contains(&route)
            || ISSUER_KEY_READ_ROUTES.contains(&route);
        if writes
            .iter()
            .any(|(write, path)| *path == route && write == method)
        {
            Some(true)
        } else if read && method == Method::GET {
            Some(false)
        } else {
            None
        }
    }

    /// Without a store: every path of a write route, with each method, is
    /// 401 without a peer, whatever the body, the query or the path
    /// segment; with one, a write method of the path (from `writes`) is 400
    /// for a malformed body, a query or a malformed segment, a read's `GET`
    /// is 400 for a malformed segment (its other cases reach the store and
    /// are the reads' tests'), and every other method is 404, all before
    /// the store is reached; an unknown path beside a route is 404.
    async fn check_write_routes(router: impl Fn() -> Router, writes: &[(Method, &str)]) {
        let mut routes: Vec<&str> = writes.iter().map(|(_, route)| *route).collect();
        routes.sort_unstable();
        routes.dedup();
        for route in routes {
            let path = filled(route);
            let mut cases: Vec<(String, Option<&str>, Vec<u8>)> = malformed_bodies()
                .into_iter()
                .map(|(content_type, body)| (path.clone(), content_type, body))
                .collect();
            for query in ["?x=1", "?", "?expected_revision=1"] {
                cases.push((
                    format!("{path}{query}"),
                    Some("application/json"),
                    b"{}".to_vec(),
                ));
            }
            let malformed = with_malformed_segment(route);
            if let Some(malformed) = &malformed {
                cases.push((malformed.clone(), Some("application/json"), b"{}".to_vec()));
            }
            for (uri, content_type, body) in cases {
                for method in &METHODS {
                    let (status, text) = status_and_body(
                        router(),
                        request(method, &uri, content_type, body.clone(), None),
                    )
                    .await;
                    assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
                    if method != Method::HEAD {
                        assert_eq!(text, r#"{"error":"unauthenticated"}"#, "{method} {uri}");
                    }
                    let handler = handled_by(route, writes, method);
                    let is_malformed = malformed.as_deref() == Some(uri.as_str());
                    if handler == Some(false) && !is_malformed {
                        continue;
                    }
                    let (status, text) = status_and_body(
                        router(),
                        request(method, &uri, content_type, body.clone(), Some(peer())),
                    )
                    .await;
                    if handler.is_some() {
                        assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {uri}");
                        assert_eq!(text, r#"{"error":"invalid_request"}"#, "{method} {uri}");
                    } else {
                        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {uri}");
                    }
                }
            }
            for unknown in [format!("{path}/x"), format!("{path}/"), path.to_uppercase()] {
                for (method, _) in writes.iter().filter(|(_, path)| *path == route) {
                    let (status, _) = status_and_body(
                        router(),
                        request(
                            method,
                            &unknown,
                            Some("application/json"),
                            "{}",
                            Some(peer()),
                        ),
                    )
                    .await;
                    assert_eq!(status, StatusCode::NOT_FOUND, "{method} {unknown}");
                }
            }
        }
    }

    /// A body the production write route `route` accepts on `method`, so
    /// that its request passes the request layer (and its handler reaches
    /// the store). A binding's and a grant's paths are the ones with two
    /// writes.
    fn valid_body(method: &Method, route: &str) -> &'static str {
        if (route == crate::admin_http::BINDING
            || route == crate::admin_http::GRANT
            || route == crate::admin_http::GRANT_BINDING
            || route == crate::admin_http::GRANT_AUDIENCE)
            && method == Method::DELETE
        {
            r#"{"expected_revision":1}"#
        } else if route == crate::admin_http::GRANTS {
            r#"{"name":"g","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"direct","scopes":["read"],"default_scopes":null,"resource_constraints":{},"max_ttl":60,"valid_until":null,"status":"enabled","activation_state":"not_required","allowed_binding_ids":["rb_1"],"resource_server_ids":[]}"#
        } else if route == crate::admin_http::GRANT_BINDINGS {
            r#"{"binding_id":"rb_1","expected_revision":1}"#
        } else if route == crate::admin_http::GRANT_AUDIENCES {
            r#"{"resource_server_id":"rsrv_1","expected_revision":1}"#
        } else if route == crate::admin_http::ISSUER_KEYS {
            r#"{"algorithm":"ES256","public_key_der":"AAAA","signing_key_reference":"key.pem"}"#
        } else if route == crate::admin_http::ISSUER_KEY {
            r#"{"status":"disabled","expected_revision":1}"#
        } else if route == crate::admin_http::BINDINGS {
            r#"{"name":"b","trust_source_id":"tsrc_1","profile":"generic_production","claim_match_policy":{"sub":"x"},"workload_principal_id":"wld_1","status":"enabled"}"#
        } else if route.ends_with("/approve") {
            r#"{"request_digest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","expected_revision":1}"#
        } else if route.ends_with("/cancel") || route.ends_with("/reject") {
            "{}"
        } else if route == crate::admin_http::INSTANCE_SECURITY_POLICY {
            r#"{"widening_second_approver":true,"expected_revision":1}"#
        } else if route == crate::admin_http::KEYSETS {
            r#"{"name":"k","status":"enabled"}"#
        } else if route == crate::admin_http::KEYSET {
            // A keyset has no short form: its update replaces the name and
            // the status.
            r#"{"name":"k","status":"disabled","expected_revision":1}"#
        } else if route == crate::admin_http::KEYSET_VERSIONS {
            r#"{"public_jwks":{"keys":[{"kty":"EC","kid":"k1","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]},"effective_at":0,"expires_at":null,"status":"enabled","provenance":{}}"#
        } else if route == crate::admin_http::KEYSET_VERSION
            || route == crate::admin_http::OPERATOR_ROLE
            || route == crate::admin_http::EGRESS_ENTRY
            || route == crate::admin_http::RESOURCE_SERVER
            || route == crate::admin_http::TENANT_ASSIGNMENT
            || route == crate::admin_http::TENANT
            || route == crate::admin_http::PRINCIPAL
            || route == crate::admin_http::SERVICE
            || route == crate::admin_http::BINDING
            || route == crate::admin_http::GRANT
        {
            r#"{"status":"disabled","expected_revision":1}"#
        } else if route == crate::admin_http::OPERATORS
            || route == crate::admin_http::OPERATOR_CREDENTIALS
        {
            r#"{"public_key_der":"MCowBQYDK2VwAyEA","trust_anchor_ref":"ca:ops"}"#
        } else if route == crate::admin_http::OPERATOR
            || route == crate::admin_http::OPERATOR_CREDENTIAL
        {
            r#"{"status":"disabled"}"#
        } else if route == crate::admin_http::OPERATOR_ROLES {
            r#"{"admin_id":"adm_1","role":"auditor","tenant_id":null}"#
        } else if route == crate::admin_http::EGRESS_ALLOWLIST {
            r#"{"purpose":"jwks","exact_destination":"https://idp.example/jwks","status":"enabled"}"#
        } else if route == crate::admin_http::RESOURCE_SERVERS {
            r#"{"audience":"https://api.example","name":"api","allowed_profiles":["wif"],"scopes":["read"],"constraint_versions":[],"status":"enabled"}"#
        } else if route == crate::admin_http::TENANT_ASSIGNMENTS {
            r#"{"tenant_id":"ten_a","allowed_profiles":["wif"],"allowed_scopes":["read"],"constraint_versions":[],"status":"enabled"}"#
        } else if route == crate::admin_http::RESOURCE_ACTIONS {
            r#"{"action_name":"a","required_scopes":["read"],"accepted_profiles":["wif"],"required_resource_dimensions":[],"live_check_required":false,"stream_capable":false,"max_stream_duration_seconds":null,"max_session_lease_seconds":15,"status":"enabled"}"#
        } else if route == crate::admin_http::RESOURCE_ACTION {
            // An action has no short form: its update replaces every
            // mutable column.
            r#"{"required_scopes":["read"],"accepted_profiles":["wif"],"required_resource_dimensions":[],"live_check_required":false,"stream_capable":false,"max_stream_duration_seconds":null,"max_session_lease_seconds":15,"status":"disabled","expected_revision":1}"#
        } else if route == crate::admin_http::CHECKER_IDENTITIES {
            r#"{"public_key_der":"MCowBQYDK2VwAyEA","status":"enabled"}"#
        } else if route == crate::admin_http::CHECKER_IDENTITY {
            // A checker has no short form either: a `null` key keeps the
            // stored one.
            r#"{"public_key_der":null,"status":"disabled","expected_revision":1}"#
        } else if route == crate::admin_http::CHECKER_TENANTS {
            r#"{"tenant_id":"ten_a","expected_revision":1}"#
        } else if route == crate::admin_http::CHECKER_TENANT {
            r#"{"expected_revision":1}"#
        } else if route == crate::admin_http::TENANTS || route == crate::admin_http::PRINCIPALS {
            r#"{"name":"t","status":"enabled"}"#
        } else if route == crate::admin_http::SERVICES {
            r#"{"name":"s","max_scopes":["read"],"max_resource_constraints":{},"resource_server_ids":[],"status":"enabled"}"#
        } else if route == crate::admin_http::SERVICE_AUDIENCES {
            r#"{"resource_server_id":"rsrv_1","expected_revision":1}"#
        } else if route == crate::admin_http::SERVICE_AUDIENCE {
            r#"{"expected_revision":1}"#
        } else if route == crate::admin_http::TRUST_SOURCES {
            r#"{"name":"s","kind":"uploaded_jwks","exact_issuer":"https://i.example","discovery_url":null,"jwks_keyset_id":"ks_1","token_review_endpoint":null,"ca_bundle_ref":null,"ca_fingerprint":null,"reviewer_credential_ref":null,"review_timeout_ms":null,"audiences":["a"],"algorithms":["ES256"],"proof_bounds":{},"assertion_profile":"reusable_jwt","stale_revocation_acknowledged":null,"replay_mode":"reusable","status":"enabled"}"#
        } else if route == crate::admin_http::TRUST_SOURCE {
            r#"{"name":"s","exact_issuer":"https://i.example","discovery_url":null,"token_review_endpoint":null,"ca_bundle_ref":null,"ca_fingerprint":null,"reviewer_credential_ref":null,"review_timeout_ms":null,"audiences":["a"],"algorithms":["ES256"],"proof_bounds":{},"assertion_profile":"reusable_jwt","stale_revocation_acknowledged":null,"replay_mode":"reusable","status":"disabled","expected_revision":1}"#
        } else {
            panic!("no valid body for {route}")
        }
    }

    /// Every production write route with a valid body: 401 without a peer;
    /// with one, 400 for a query, a malformed segment or a segment with a
    /// NUL (before the store), and otherwise the store, which this pool
    /// never connects to: 503, the outage.
    #[tokio::test]
    async fn every_real_write_route_reaches_the_store_with_a_valid_body() {
        for (method, route) in ADMIN_WRITE_ROUTES {
            let body = valid_body(&method, route);
            let path = filled(route);
            let mut refused = vec![format!("{path}?x=1"), format!("{path}?")];
            refused.extend(with_malformed_segment(route));
            for (segment, with_nul) in [
                ("op_1", "op%001"),
                ("ten_a", "ten%00a"),
                ("xkeyset", "xkey%00set"),
                ("xversion", "xver%00sion"),
                ("xadmin", "xad%00min"),
                ("xcredential", "xcreden%00tial"),
                ("xbinding", "xbin%00ding"),
                ("xsource", "xsou%00rce"),
                ("xentry", "xen%00try"),
                ("xrs", "xr%00s"),
                ("xassignment", "xassign%00ment"),
                ("xaction", "xac%00tion"),
                ("xchecker", "xche%00cker"),
                ("xprincipal", "xprin%00cipal"),
                ("xservice", "xser%00vice"),
                ("xgrant", "xgr%00ant"),
                ("xkid", "xk%00id"),
            ] {
                if path.contains(segment) {
                    refused.push(path.replacen(segment, with_nul, 1));
                }
            }
            for uri in refused.iter().chain([&path]) {
                let (status, text) = status_and_body(
                    admin_router(state()),
                    request(&method, uri, Some("application/json"), body, None),
                )
                .await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
                assert_eq!(text, r#"{"error":"unauthenticated"}"#);
            }
            // With the credential check on: these are before the store.
            for uri in &refused {
                let (status, text) = status_and_body(
                    admin_router(state()),
                    request(&method, uri, Some("application/json"), body, Some(peer())),
                )
                .await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {uri}");
                assert_eq!(text, r#"{"error":"invalid_request"}"#);
            }
            let (status, text) = status_and_body(
                admin_router(state()),
                request(&method, &path, Some("application/json"), body, Some(peer())),
            )
            .await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{method} {path}");
            assert_eq!(text, r#"{"error":"auth_unavailable"}"#);
        }
    }

    #[tokio::test]
    async fn every_write_route_refuses_before_the_store() {
        check_write_routes(|| admin_router(unchecked_state()), &ADMIN_WRITE_ROUTES).await;
        let test_writes: Vec<(Method, &str)> = ADMIN_WRITE_ROUTES
            .into_iter()
            .chain(TEST_WRITE_ROUTES)
            .collect();
        check_write_routes(|| test_router(unchecked_state()), &test_writes).await;
        let probe = r#"{"name":"a","expected_revision":1}"#;
        // A well-formed body with a malformed segment or a query is 401
        // without a peer, and 400 with one, before the store (which this
        // pool would answer 503).
        for (method, path) in [
            (Method::PATCH, "/admin/v1/test-probes/%FF"),
            (Method::DELETE, "/admin/v1/test-probes/%FF"),
            (
                Method::PATCH,
                "/admin/v1/test-probes/tsrc_1?expected_revision=1",
            ),
            (Method::POST, "/admin/v1/test-probes?x=1"),
            (Method::POST, "/admin/v1/test-probes?"),
            (Method::POST, "/admin/v1/operations?limit=1"),
        ] {
            let (status, text) = status_and_body(
                test_router(state()),
                request(&method, path, Some("application/json"), probe, None),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
            assert_eq!(text, r#"{"error":"unauthenticated"}"#);
            let (status, text) = status_and_body(
                test_router(state()),
                request(&method, path, Some("application/json"), probe, Some(peer())),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {path}");
            assert_eq!(text, r#"{"error":"invalid_request"}"#);
        }
        // A well-formed body passes the request layer and reaches the store,
        // which this pool never connects to: 503, the outage.
        for (method, path, body) in [
            (Method::POST, PROBES, probe.to_owned()),
            (
                Method::PATCH,
                "/admin/v1/test-probes/tsrc_1",
                probe.to_owned(),
            ),
            (
                Method::DELETE,
                "/admin/v1/test-probes/tsrc_1",
                probe.to_owned(),
            ),
            (Method::POST, INSTANCE_OPERATIONS, probe.to_owned()),
            (
                Method::POST,
                UPLOADS,
                upload_of_size(KEYSET_UPLOAD_BODY_LIMIT),
            ),
        ] {
            let (status, text) = status_and_body(
                test_router(unchecked_state()),
                request(&method, path, Some("application/json"), body, Some(peer())),
            )
            .await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{method} {path}");
            assert_eq!(text, r#"{"error":"auth_unavailable"}"#);
        }
    }

    /// The bodies and statuses of a write's success.
    #[tokio::test]
    async fn the_written_envelopes() {
        #[derive(Serialize)]
        struct Object {
            id: &'static str,
            revision: i64,
        }
        let object = || Object {
            id: "tsrc_1",
            revision: 2,
        };
        let cases: [(Written<Object, Object>, StatusCode, &str); 3] = [
            (
                Written::Created(object()),
                StatusCode::CREATED,
                r#"{"result":"applied","object":{"id":"tsrc_1","revision":2}}"#,
            ),
            (
                Written::Updated(object()),
                StatusCode::OK,
                r#"{"result":"applied","object":{"id":"tsrc_1","revision":2}}"#,
            ),
            (
                Written::Pending(object()),
                StatusCode::ACCEPTED,
                r#"{"result":"pending","operation":{"id":"tsrc_1","revision":2}}"#,
            ),
        ];
        for (written, status, body) in cases {
            let response = written.into_response();
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
            assert!(response.headers().get(header::RETRY_AFTER).is_none());
            let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
            assert_eq!(bytes, body.as_bytes());
        }
    }

    /// A generator that gives `left` IDs and then fails, counting its
    /// calls.
    struct Failing {
        left: std::sync::Mutex<usize>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl Failing {
        fn after(left: usize) -> Self {
            Self {
                left: std::sync::Mutex::new(left),
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl IdGenerator for Failing {
        fn new_id(&self, kind: IdKind) -> Result<String, IdError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut left = self.left.lock().unwrap();
            if *left == 0 {
                return Err(IdError::SourceFailed);
            }
            *left -= 1;
            Ok(format!("{}_{left}", kind.prefix()))
        }
    }

    #[test]
    fn new_ids_gives_one_per_kind_or_the_first_failure() {
        let ids = Failing::after(3);
        let kinds = [
            IdKind::AdministrativeOperation,
            IdKind::AuditEvent,
            IdKind::AuditEvent,
        ];
        assert_eq!(new_ids(&ids, kinds).unwrap(), ["oper_2", "evt_1", "evt_0"]);
        let ids = Failing::after(1);
        assert_eq!(new_ids(&ids, kinds).unwrap_err(), IdError::SourceFailed);
        assert_eq!(ids.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(new_ids(&ids, []).unwrap(), [] as [String; 0]);
    }

    /// The timeouts are set for the transaction only, each from its own
    /// parameter and its own `pg_settings` row (the minimum, in
    /// milliseconds), the state's bounds in whole milliseconds within
    /// PostgreSQL's range; the defaults are 5 s and 30 s, and a new state
    /// has them.
    #[tokio::test]
    async fn the_write_timeouts_are_transaction_local_and_bounded() {
        let statement = SET_TIMEOUTS
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            statement,
            "SELECT pg_catalog.set_config('lock_timeout', \
             (CASE WHEN l.setting::bigint = 0 THEN $1::bigint \
             ELSE least(l.setting::bigint, $1::bigint) END)::text || 'ms', true), \
             pg_catalog.set_config('statement_timeout', \
             (CASE WHEN s.setting::bigint = 0 THEN $2::bigint \
             ELSE least(s.setting::bigint, $2::bigint) END)::text || 'ms', true) \
             FROM pg_catalog.pg_show_all_settings() l, pg_catalog.pg_show_all_settings() s \
             WHERE l.name = 'lock_timeout' AND l.unit = 'ms' \
             AND s.name = 'statement_timeout' AND s.unit = 'ms'"
        );
        assert_eq!(DEFAULT_LOCK_TIMEOUT, Duration::from_secs(5));
        assert_eq!(DEFAULT_STATEMENT_TIMEOUT, Duration::from_secs(30));
        let state = state();
        assert_eq!(
            (state.lock_timeout, state.statement_timeout),
            (DEFAULT_LOCK_TIMEOUT, DEFAULT_STATEMENT_TIMEOUT)
        );
        let state = state.with_write_timeouts(Duration::from_millis(7), Duration::from_secs(9));
        assert_eq!(
            (state.lock_timeout, state.statement_timeout),
            (Duration::from_millis(7), Duration::from_secs(9))
        );
        assert_eq!(timeout_millis(DEFAULT_LOCK_TIMEOUT), 5_000);
        assert_eq!(timeout_millis(DEFAULT_STATEMENT_TIMEOUT), 30_000);
        assert_eq!(timeout_millis(Duration::from_micros(150_900)), 150);
        // Never 0, which turns a timeout off, and never past `INT_MAX`.
        assert_eq!(timeout_millis(Duration::ZERO), 1);
        assert_eq!(timeout_millis(Duration::from_micros(999)), 1);
        assert_eq!(
            timeout_millis(Duration::from_millis(2_147_483_647)),
            2_147_483_647
        );
        assert_eq!(
            timeout_millis(Duration::from_millis(2_147_483_648)),
            2_147_483_647
        );
        assert_eq!(timeout_millis(Duration::MAX), 2_147_483_647);
    }

    /// The minimum rule, in milliseconds: `(session, configured, bound)`.
    /// A session value of 0 is "none" and takes the configured bound; a
    /// smaller session value wins, a larger one loses; the bound is always
    /// within 1 and `INT_MAX`. The database test
    /// `the_statement_applies_the_minimum_rule` checks [`SET_TIMEOUTS`]
    /// against the same table.
    const BOUNDS: [(u64, u64, u64); 11] = [
        (0, 5_000, 5_000),
        (150, 5_000, 150),
        (60_000, 200, 200),
        (200, 200, 200),
        (1, 30_000, 1),
        (0, 0, 1),
        (300, 0, 1),
        (2_147_483_647, 5_000, 5_000),
        (5_000, u64::MAX, 5_000),
        (0, u64::MAX, 2_147_483_647),
        (2_147_483_647, u64::MAX, 2_147_483_647),
    ];

    #[test]
    fn effective_bound_takes_the_minimum_with_zero_as_none() {
        for (session, configured, bound) in BOUNDS {
            assert_eq!(
                effective_bound(session, configured),
                bound,
                "{session} {configured}"
            );
        }
        assert_eq!(MAX_TIMEOUT_MILLIS, 2_147_483_647);
    }

    /// The helper against a real PostgreSQL server: the transaction's
    /// level, the credential check, the ID failure, commit and rollback,
    /// the 503s of a serialization failure and of a failed `COMMIT`, and
    /// the transaction's timeouts, and the reads' transaction and its
    /// timeouts.
    /// Needs `SKYOAUTH_IT_DATABASE_URL`, as the `service/tests` database
    /// tests (see `service/tests/common/mod.rs`).
    mod database {
        use std::str::FromStr;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::task::{Context, Poll};

        use axum::body::Bytes;
        use hyper::body::{Body as HttpBody, Frame};
        use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool};

        use super::*;
        use crate::admin_http::operations::{bounded_read, end_read};
        use crate::admin_http::test_support::{with_admin_peer, with_admin_peer_anchored};
        use crate::ids::test_support::SequentialIds;
        use crate::persistence::{self, DatabaseConfig};

        /// The seeded operator's credential.
        const KEY: &str = "key_adm_probe";

        /// A database of its own, dropped by [`Db::drop`] or, after a
        /// failure, by `Drop`.
        struct Db {
            admin_url: String,
            name: String,
            pool: Option<PgPool>,
        }

        impl Db {
            /// A fresh database, migrated, with the operator `adm_probe`
            /// (credential [`KEY`], no binding), the probe tables, and a
            /// pool whose sessions default to `REPEATABLE READ`. Every
            /// session, the setup pool's (migration and seed) included,
            /// starts with no `lock_timeout` and no `statement_timeout` (0,
            /// startup parameters of every connection, which take
            /// precedence over a role's or a database's settings): a known
            /// baseline, so that a login role or a database with timeouts
            /// of its own cannot change a test's bounds, which the minimum
            /// rule would otherwise cut.
            async fn create() -> Self {
                let admin_url = std::env::var("SKYOAUTH_IT_DATABASE_URL")
                    .ok()
                    .filter(|url| !url.is_empty())
                    .expect("SKYOAUTH_IT_DATABASE_URL must be set to run this database test");
                // Unique across the process's parallel tests (the counter)
                // and across processes and reruns (the PID and the time).
                static COUNTER: AtomicUsize = AtomicUsize::new(0);
                let count = COUNTER.fetch_add(1, Ordering::Relaxed);
                let nanos = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                let name = format!("skyoauth_test_{}_write_{count}_{nanos}", std::process::id());
                let mut admin = PgConnection::connect(&admin_url).await.unwrap();
                // The name is digits, letters and underscores.
                sqlx::raw_sql(AssertSqlSafe(format!(
                    "CREATE DATABASE {name} TEMPLATE template0 ENCODING 'UTF8'"
                )))
                .execute(&mut admin)
                .await
                .unwrap();
                admin.close().await.unwrap();
                let mut db = Self {
                    admin_url,
                    name,
                    pool: None,
                };
                let connect = PgConnectOptions::from_str(&db.admin_url)
                    .unwrap()
                    .database(&db.name)
                    .options([("lock_timeout", "0"), ("statement_timeout", "0")]);
                let config =
                    DatabaseConfig::new(connect.clone(), None, 2, Duration::from_secs(10)).unwrap();
                let setup = persistence::connect(&config).await.unwrap();
                persistence::migrate(&setup).await.unwrap();
                seed(&setup).await;
                setup.close().await;
                let pool = PgPoolOptions::new()
                    .max_connections(4)
                    .acquire_timeout(Duration::from_secs(10))
                    .connect_with(
                        connect.options([("default_transaction_isolation", "repeatable read")]),
                    )
                    .await
                    .unwrap();
                db.pool = Some(pool);
                db
            }

            fn pool(&self) -> &PgPool {
                self.pool.as_ref().unwrap()
            }

            async fn drop(mut self) {
                if let Some(pool) = self.pool.take() {
                    pool.close().await;
                }
                drop_database(&self.admin_url, &self.name).await;
                self.name.clear();
            }
        }

        /// A test that fails before [`Db::drop`] drops its database on a
        /// thread with a runtime of its own; errors are ignored.
        impl Drop for Db {
            fn drop(&mut self) {
                if self.name.is_empty() {
                    return;
                }
                let (admin_url, name) = (self.admin_url.clone(), self.name.clone());
                let cleanup = std::thread::spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .ok()?;
                    runtime.block_on(drop_database(&admin_url, &name));
                    Some(())
                });
                let _ = cleanup.join();
            }
        }

        /// `DROP DATABASE … WITH (FORCE)`, retried for up to 5 s while it
        /// is refused with 42501 (as `trust::keyset`'s database tests).
        async fn drop_database(admin_url: &str, name: &str) {
            let Ok(mut admin) = PgConnection::connect(admin_url).await else {
                return;
            };
            let start = std::time::Instant::now();
            loop {
                let result = sqlx::raw_sql(AssertSqlSafe(format!(
                    "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
                )))
                .execute(&mut admin)
                .await;
                let Err(err) = result else { return };
                let denied = err
                    .as_database_error()
                    .and_then(|err| err.code())
                    .is_some_and(|code| code == "42501");
                if !denied || start.elapsed() >= Duration::from_secs(5) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        /// The operator (in plain SQL: the registry's operator writers
        /// stay with their listed callers) and the probe tables:
        /// `write_probe`, and `write_probe_commit`, whose deferred trigger
        /// raises the SQLSTATE a row names at `COMMIT`.
        async fn seed(pool: &PgPool) {
            sqlx::raw_sql(
                "INSERT INTO admin_identity (id, status, created_at) \
                   VALUES ('adm_probe', 'enabled', timestamptz 'epoch' + interval '1790000000 seconds'); \
                 INSERT INTO admin_credential \
                   (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
                   VALUES ('crd_adm_probe', 'adm_probe', 'key_adm_probe', 'ed25519', \
                   'deployment/operator-ca', 'enabled');",
            )
            .execute(pool)
            .await
            .unwrap();
            sqlx::raw_sql(
                "CREATE TABLE write_probe (id text PRIMARY KEY, name text NOT NULL); \
                 CREATE TABLE write_probe_commit (code text NOT NULL); \
                 CREATE FUNCTION write_probe_commit_fail() RETURNS trigger \
                   LANGUAGE plpgsql AS $$ \
                   BEGIN RAISE EXCEPTION 'probe' USING ERRCODE = NEW.code; END $$; \
                 CREATE CONSTRAINT TRIGGER write_probe_commit_fail \
                   AFTER INSERT ON write_probe_commit DEFERRABLE INITIALLY DEFERRED \
                   FOR EACH ROW EXECUTE FUNCTION write_probe_commit_fail();",
            )
            .execute(pool)
            .await
            .unwrap();
        }

        /// The response of `body` sent by `identity` to `method path`, from
        /// the fake acceptor's unchecked peer (`with_admin_peer`).
        async fn send(
            state: &AdminState,
            identity: &str,
            method: Method,
            path: &str,
            body: &str,
        ) -> (StatusCode, Option<String>, serde_json::Value) {
            send_as(state, identity, None, method, path, body).await
        }

        /// [`send`] from a peer whose chain verified under the trust anchor
        /// references `refs` (`with_admin_peer_anchored`), or, for `None`,
        /// from the unchecked peer.
        async fn send_as(
            state: &AdminState,
            identity: &str,
            refs: Option<&[&str]>,
            method: Method,
            path: &str,
            body: &str,
        ) -> (StatusCode, Option<String>, serde_json::Value) {
            let request = request(
                &method,
                path,
                Some("application/json"),
                body.to_owned(),
                None,
            );
            let request = match refs {
                None => with_admin_peer(request, identity),
                Some(refs) => with_admin_peer_anchored(request, identity, refs),
            };
            let response = test_router(state.clone()).oneshot(request).await.unwrap();
            let status = response.status();
            let retry_after = response
                .headers()
                .get(header::RETRY_AFTER)
                .map(|value| value.to_str().unwrap().to_owned());
            let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
            (status, retry_after, serde_json::from_slice(&bytes).unwrap())
        }

        async fn create(
            state: &AdminState,
            identity: &str,
            name: &str,
        ) -> (StatusCode, Option<String>, serde_json::Value) {
            let body = format!(r#"{{"name":"{name}","expected_revision":0}}"#);
            send(state, identity, Method::POST, PROBES, &body).await
        }

        async fn rows(pool: &PgPool, name: &str) -> i64 {
            sqlx::query_scalar("SELECT count(*) FROM write_probe WHERE name = $1")
                .bind(name)
                .fetch_one(pool)
                .await
                .unwrap()
        }

        /// The test's time.
        const AT: u64 = 1_790_000_000;

        struct Fixed;

        impl crate::operation::Clock for Fixed {
            fn now(&self) -> SystemTime {
                SystemTime::UNIX_EPOCH + Duration::from_secs(AT)
            }
        }

        fn state_of(db: &Db) -> AdminState {
            AdminState::new(db.pool().clone(), Arc::new(Fixed))
                .with_ids(Arc::new(SequentialIds::new()))
        }

        fn error(code: &str) -> serde_json::Value {
            serde_json::json!({ "error": code })
        }

        /// `Ok` commits, with the generated ID; `Err` rolls back, the
        /// call's insert included; and the transaction is `READ
        /// COMMITTED` under a `REPEATABLE READ` default.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn ok_commits_and_err_rolls_back_at_read_committed() {
            let db = Db::create().await;
            let state = state_of(&db);
            let default: String = sqlx::query_scalar("SHOW default_transaction_isolation")
                .fetch_one(db.pool())
                .await
                .unwrap();
            assert_eq!(default, "repeatable read");

            let (status, retry, body) = create(&state, KEY, "kept").await;
            assert_eq!((status, retry), (StatusCode::CREATED, None));
            assert_eq!(
                body,
                serde_json::json!({"result": "applied", "object": {
                    "id": "tsrc_00000000000000000000000001",
                    "event_id": "evt_00000000000000000000000001",
                    "by": KEY, "at": AT, "name": "kept",
                    "acknowledge_widening": false, "isolation": null, "timeouts": null,
                    "allowed": DEFAULT_ALLOWED_ALGORITHMS_LEN, "revision": 1,
                }})
            );
            assert_eq!(rows(db.pool(), "kept").await, 1);

            let (status, retry, body) = create(&state, KEY, "fail").await;
            assert_eq!((status, retry), (StatusCode::CONFLICT, None));
            assert_eq!(body, error("conflict"));
            assert_eq!(rows(db.pool(), "fail").await, 0);

            let (status, _, body) = create(&state, KEY, "isolation").await;
            assert_eq!(status, StatusCode::CREATED);
            assert_eq!(body["object"]["isolation"], "read committed");

            let (status, _, body) = send(
                &state,
                KEY,
                Method::PATCH,
                "/admin/v1/test-probes/tsrc_9",
                r#"{"name":"a","expected_revision":4,"acknowledge_widening":true}"#,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body["result"], "applied");
            assert_eq!(body["object"]["revision"], 5);
            let (status, _, body) = send(
                &state,
                KEY,
                Method::PATCH,
                "/admin/v1/test-probes/tsrc_9",
                r#"{"name":"a","expected_revision":4}"#,
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED);
            assert_eq!(
                body,
                serde_json::json!({"result": "pending", "operation": {
                    "id": "tsrc_9", "expected_revision": 4,
                }})
            );
            db.drop().await;
        }

        const DEFAULT_ALLOWED_ALGORITHMS_LEN: usize = crate::jwk::DEFAULT_ALLOWED_ALGORITHMS.len();

        /// A peer whose identity names no usable credential is 401, the
        /// bytes of no peer, before any ID is generated or the call runs.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn an_unknown_credential_is_401_before_the_call() {
            let db = Db::create().await;
            let failing = state_of(&db).with_ids(Arc::new(Failing::after(0)));
            for state in [state_of(&db), failing] {
                for identity in ["key_unknown", "KEY_ADM_PROBE", "key_adm_probe ", ""] {
                    let (status, retry, body) = create(&state, identity, "unknown").await;
                    assert_eq!(
                        (status, retry),
                        (StatusCode::UNAUTHORIZED, None),
                        "{identity}"
                    );
                    assert_eq!(body, error("unauthenticated"));
                }
            }
            assert_eq!(rows(db.pool(), "unknown").await, 0);
            db.drop().await;
        }

        /// An ID that cannot be generated is 500, and nothing is written.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn an_id_failure_is_500_and_writes_nothing() {
            let db = Db::create().await;
            let state = state_of(&db).with_ids(Arc::new(Failing::after(0)));
            let (status, retry, body) = create(&state, KEY, "no_id").await;
            assert_eq!((status, retry), (StatusCode::INTERNAL_SERVER_ERROR, None));
            assert_eq!(body, error("server_error"));
            assert_eq!(rows(db.pool(), "no_id").await, 0);
            db.drop().await;
        }

        /// A `40001` in the call, and one or a `40P01` at `COMMIT`, is 503
        /// with `Retry-After: 1`, and nothing is written; a SQLSTATE at
        /// `COMMIT` other than class 08 or `57P0x` maps through
        /// `from_registry` as the same error before `COMMIT` would: a guard
        /// is 409, an unknown SQLSTATE or a unique violation of no known
        /// constraint 500, never the 503 of an unknown outcome.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_failed_commit_with_a_sqlstate_maps_by_its_family() {
            let db = Db::create().await;
            let state = state_of(&db);
            for (name, status, retry, code) in [
                (
                    "serialize",
                    StatusCode::SERVICE_UNAVAILABLE,
                    Some("1"),
                    "auth_unavailable",
                ),
                (
                    "commit-40001",
                    StatusCode::SERVICE_UNAVAILABLE,
                    Some("1"),
                    "auth_unavailable",
                ),
                (
                    "commit-40P01",
                    StatusCode::SERVICE_UNAVAILABLE,
                    Some("1"),
                    "auth_unavailable",
                ),
                // Class 08 and `57P0x` at `COMMIT`: the 503 of an unknown
                // outcome, without `Retry-After` (here the server rolled
                // back, but a client cannot tell).
                (
                    "commit-08006",
                    StatusCode::SERVICE_UNAVAILABLE,
                    None,
                    "auth_unavailable",
                ),
                (
                    "commit-57P01",
                    StatusCode::SERVICE_UNAVAILABLE,
                    None,
                    "auth_unavailable",
                ),
                ("commit-SK001", StatusCode::CONFLICT, None, "conflict"),
                (
                    "commit-P0001",
                    StatusCode::INTERNAL_SERVER_ERROR,
                    None,
                    "server_error",
                ),
                (
                    "commit-23505",
                    StatusCode::INTERNAL_SERVER_ERROR,
                    None,
                    "server_error",
                ),
            ] {
                let (actual, retry_after, body) = create(&state, KEY, name).await;
                assert_eq!(actual, status, "{name}");
                assert_eq!(retry_after.as_deref(), retry, "{name}");
                assert_eq!(body, error(code), "{name}");
                assert_eq!(rows(db.pool(), name).await, 0, "{name}");
            }
            let count: i64 = sqlx::query_scalar("SELECT count(*) FROM write_probe_commit")
                .fetch_one(db.pool())
                .await
                .unwrap();
            assert_eq!(count, 0);
            // The pool is still usable after each failure.
            let (status, _, _) = create(&state, KEY, "after").await;
            assert_eq!(status, StatusCode::CREATED);
            db.drop().await;
        }

        /// An SQL error of the credential check is 500 `server_error`:
        /// neither the 401 of a credential that is not usable nor the 503
        /// of an outage, and nothing is written. The check's table is
        /// renamed in the test's own database (42P01 at the check).
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_credential_check_error_is_500() {
            let db = Db::create().await;
            sqlx::raw_sql("ALTER TABLE admin_credential RENAME TO admin_credential_renamed")
                .execute(db.pool())
                .await
                .unwrap();
            let (status, retry, body) = create(&state_of(&db), KEY, "unchecked").await;
            assert_eq!((status, retry), (StatusCode::INTERNAL_SERVER_ERROR, None));
            assert_eq!(body, error("server_error"));
            assert_eq!(rows(db.pool(), "unchecked").await, 0);
            db.drop().await;
        }

        /// A dry run returns what its call returned and every ID it
        /// generated, and keeps nothing; its errors, the deferred triggers'
        /// included, are the write's; and the pool serves a write after it.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_dry_run_rolls_back_and_runs_the_deferred_triggers() {
            let db = Db::create().await;
            let state = state_of(&db);
            let dry = async |identity: &str, name: &str| {
                let body = format!(r#"{{"name":"{name}","expected_revision":0}}"#);
                send(&state, identity, Method::POST, DRY_PROBES, &body).await
            };

            let (status, _, body) = dry(KEY, "dry").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                body,
                serde_json::json!({
                    "dry_run": true,
                    "mode": "success",
                    "acknowledgement_required": false,
                    "events": [],
                    "changes": [],
                    "not_shown": [],
                    "generated": [],
                })
            );
            assert_eq!(rows(db.pool(), "dry").await, 0);

            // 409 unless the transaction is READ COMMITTED.
            let (status, _, _) = dry(KEY, "isolation").await;
            assert_eq!(status, StatusCode::OK);

            for (name, status, code) in [
                ("fail", StatusCode::CONFLICT, "conflict"),
                // Deferred: raised only because the run forces them.
                ("commit-SK001", StatusCode::CONFLICT, "conflict"),
                (
                    "commit-40001",
                    StatusCode::SERVICE_UNAVAILABLE,
                    "auth_unavailable",
                ),
                (
                    "commit-23505",
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                ),
            ] {
                let (actual, _, body) = dry(KEY, name).await;
                assert_eq!((actual, body), (status, error(code)), "{name}");
                assert_eq!(rows(db.pool(), name).await, 0, "{name}");
            }

            let (status, _, body) = dry("key_unknown", "dry").await;
            assert_eq!(
                (status, body),
                (StatusCode::UNAUTHORIZED, error("unauthenticated"))
            );

            let count: i64 = sqlx::query_scalar(
                "SELECT (SELECT count(*) FROM write_probe) \
                   + (SELECT count(*) FROM write_probe_commit)",
            )
            .fetch_one(db.pool())
            .await
            .unwrap();
            assert_eq!(count, 0);
            let (status, _, _) = create(&state, KEY, "after").await;
            assert_eq!(status, StatusCode::CREATED);
            db.drop().await;
        }

        /// A dry run shows an object only to a caller its `GET` route
        /// authorizes, whatever the write authorized: the `shows-policy`
        /// probe, which needs no role, shows the policy, an instance
        /// `security_admin`'s read. Without the binding it is that read's
        /// 403, and nothing is kept; with it, the policy.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_dry_run_shows_only_what_the_caller_may_read() {
            let db = Db::create().await;
            let state = state_of(&db);
            sqlx::raw_sql(
                "INSERT INTO instance_security_policy \
                   (instance_id, widening_second_approver, single_actor_mode) \
                   VALUES ('019a9f3c-5b2e-7c41-9d8e-0123456789ab', true, false)",
            )
            .execute(db.pool())
            .await
            .unwrap();
            let body = r#"{"name":"shows-policy","expected_revision":0}"#;

            let (status, _, answer) = send(&state, KEY, Method::POST, DRY_PROBES, body).await;
            assert_eq!(
                (status, answer),
                (StatusCode::FORBIDDEN, error("forbidden"))
            );
            assert_eq!(rows(db.pool(), "shows-policy").await, 0);

            sqlx::raw_sql(
                "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
                   VALUES ('rb_probe', 'adm_probe', 'security_admin', NULL, 'enabled')",
            )
            .execute(db.pool())
            .await
            .unwrap();
            let (status, _, answer) = send(&state, KEY, Method::POST, DRY_PROBES, body).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            let change = &answer["changes"][0];
            assert_eq!(change["kind"], "instance_security_policy");
            assert_eq!(change["before"], serde_json::Value::Null);
            assert_eq!(change["after"]["widening_second_approver"], true);
            assert_eq!(rows(db.pool(), "shows-policy").await, 0);
            db.drop().await;
        }

        /// The simple-query message of sqlx's `COMMIT`: `Q`, the length
        /// (4 + 7) and the text with its NUL.
        const COMMIT_MESSAGE: &[u8] = b"Q\0\0\0\x0bCOMMIT\0";

        /// A TCP proxy to `target` that forwards every byte both ways,
        /// the first [`COMMIT_MESSAGE`] it sees included (the credential
        /// check's read transaction), until the client sends another: it
        /// then closes both connections without forwarding it, so the
        /// client loses its connection at the write's `COMMIT`, with no
        /// SQLSTATE, and the server rolls the transaction back. Returns
        /// its port and the count of its cuts.
        async fn commit_cutting_proxy(target: (String, u16)) -> (u16, Arc<AtomicUsize>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let cuts = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&cuts);
            let commits = Arc::new(AtomicUsize::new(0));
            tokio::spawn(async move {
                while let Ok((client, _)) = listener.accept().await {
                    let target = target.clone();
                    let cuts = Arc::clone(&counted);
                    let commits = Arc::clone(&commits);
                    tokio::spawn(async move {
                        let Ok(server) = TcpStream::connect(target).await else {
                            return;
                        };
                        let (mut client_read, mut client_write) = client.into_split();
                        let (mut server_read, mut server_write) = server.into_split();
                        let upstream = async {
                            let mut buffer = vec![0; 8192];
                            // The bytes seen so far that may start the
                            // message, across reads.
                            let mut seen = Vec::new();
                            loop {
                                let read = match client_read.read(&mut buffer).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(read) => read,
                                };
                                seen.extend_from_slice(&buffer[..read]);
                                if seen
                                    .windows(COMMIT_MESSAGE.len())
                                    .any(|window| window == COMMIT_MESSAGE)
                                    && commits.fetch_add(1, Ordering::SeqCst) > 0
                                {
                                    cuts.fetch_add(1, Ordering::SeqCst);
                                    return;
                                }
                                if server_write.write_all(&buffer[..read]).await.is_err() {
                                    return;
                                }
                                let keep = seen.len().saturating_sub(COMMIT_MESSAGE.len() - 1);
                                seen.drain(..keep);
                            }
                        };
                        let downstream = tokio::io::copy(&mut server_read, &mut client_write);
                        tokio::select! {
                            () = upstream => {}
                            _ = downstream => {}
                        }
                    });
                }
            });
            (port, cuts)
        }

        /// A `COMMIT` that fails at the connection, with no SQLSTATE, is 503
        /// `auth_unavailable` without `Retry-After`: the outcome is unknown
        /// to the client (here the server rolled back).
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_connection_lost_at_commit_is_503_without_retry_after() {
            let db = Db::create().await;
            let options = PgConnectOptions::from_str(&db.admin_url).unwrap();
            let target = (options.get_host().to_owned(), options.get_port());
            let (port, cuts) = commit_cutting_proxy(target).await;
            let pool = PgPoolOptions::new()
                .max_connections(2)
                .acquire_timeout(Duration::from_secs(10))
                .connect_with(
                    options
                        .database(&db.name)
                        .host("127.0.0.1")
                        .port(port)
                        .ssl_mode(sqlx::postgres::PgSslMode::Disable),
                )
                .await
                .unwrap();
            let state = AdminState::new(pool.clone(), Arc::new(Fixed))
                .with_ids(Arc::new(SequentialIds::new()));
            let (status, retry, body) = create(&state, KEY, "cut").await;
            assert_eq!((status, retry), (StatusCode::SERVICE_UNAVAILABLE, None));
            assert_eq!(body, error("auth_unavailable"));
            // The write reached `COMMIT`: the 503 is not an earlier step's.
            assert_eq!(cuts.load(Ordering::SeqCst), 1);
            assert_eq!(rows(db.pool(), "cut").await, 0);
            pool.close().await;
            db.drop().await;
        }

        /// The session's `lock_timeout` and `statement_timeout`, as
        /// `current_setting` reads them, space separated.
        /// A pool of `size` connections to `db` whose sessions set both
        /// timeouts explicitly to none (0, startup options of the
        /// connection), whatever the login role's or the database's own
        /// settings are (an `ALTER ROLE ... SET lock_timeout = '50ms'`,
        /// say): a test of the state's bounds then measures those alone,
        /// and a bound that is not applied leaves the wait unbounded.
        async fn untimed_pool(db: &Db, size: u32) -> PgPool {
            let pool = PgPoolOptions::new()
                .max_connections(size)
                .acquire_timeout(Duration::from_secs(10))
                .connect_with(
                    PgConnectOptions::from_str(&db.admin_url)
                        .unwrap()
                        .database(&db.name)
                        .options([("lock_timeout", "0"), ("statement_timeout", "0")]),
                )
                .await
                .unwrap();
            assert_eq!(session_timeouts(&pool).await, "0 0");
            pool
        }

        async fn session_timeouts(pool: &PgPool) -> String {
            sqlx::query_scalar(
                "SELECT current_setting('lock_timeout') || ' ' \
                   || current_setting('statement_timeout')",
            )
            .fetch_one(pool)
            .await
            .unwrap()
        }

        /// The write's transaction runs with the state's two bounds, each
        /// its own (the defaults, 5 s and 30 s, then a test's), and
        /// neither outlives it: on a pool of one connection, the session
        /// reads its own settings again after the `COMMIT`, and after a
        /// `ROLLBACK`. The session's own settings are set to none first, so
        /// that the test holds for a login role or a database with timeouts
        /// of its own.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn the_timeouts_hold_for_the_write_transaction_only() {
            let db = Db::create().await;
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(10))
                .connect_with(
                    PgConnectOptions::from_str(&db.admin_url)
                        .unwrap()
                        .database(&db.name),
                )
                .await
                .unwrap();
            // A known baseline, whatever the login role's or the
            // database's own settings are: none (0), so that the state's
            // bounds are the transaction's, as the minimum rule gives.
            sqlx::query("SET lock_timeout = 0")
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("SET statement_timeout = 0")
                .execute(&pool)
                .await
                .unwrap();
            let before = session_timeouts(&pool).await;
            assert_eq!(before, "0 0");
            let defaults = AdminState::new(pool.clone(), Arc::new(Fixed))
                .with_ids(Arc::new(SequentialIds::new()));
            let (status, _, body) = create(&defaults, KEY, "timeouts").await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            assert_eq!(body["object"]["timeouts"], "5s 30s");
            assert_eq!(session_timeouts(&pool).await, before);

            // A test's bounds, the same generator (the IDs go on).
            let short = defaults
                .with_write_timeouts(Duration::from_millis(1234), Duration::from_millis(4567));
            let (status, _, body) = create(&short, KEY, "timeouts").await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            assert_eq!(body["object"]["timeouts"], "1234ms 4567ms");
            assert_eq!(session_timeouts(&pool).await, before);
            let (status, _, _) = create(&short, KEY, "fail").await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(session_timeouts(&pool).await, before);
            assert_eq!(rows(&pool, "timeouts").await, 2);
            pool.close().await;
            db.drop().await;
        }

        /// A read's transaction (`bounded_read`, every `GET`'s) is
        /// `REPEATABLE READ` and `READ ONLY` and runs with the state's two
        /// bounds by the write's minimum rule (a stricter session value
        /// wins), and neither outlives it: on a pool of one connection, the
        /// session reads its own settings again after the read's `COMMIT`.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn the_timeouts_hold_for_the_read_transaction_only() {
            let db = Db::create().await;
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(10))
                .connect_with(
                    PgConnectOptions::from_str(&db.admin_url)
                        .unwrap()
                        .database(&db.name),
                )
                .await
                .unwrap();
            let state = AdminState::new(pool.clone(), Arc::new(Fixed))
                .with_write_timeouts(Duration::from_millis(1234), Duration::from_millis(4567));
            for (session, inside, after) in [
                ("0", "1234ms 4567ms", "0 0"),
                ("100", "100ms 4567ms", "100ms 0"),
            ] {
                // The session's own values: a digit string of the table.
                sqlx::raw_sql(AssertSqlSafe(format!(
                    "SET lock_timeout = {session}; SET statement_timeout = 0"
                )))
                .execute(&pool)
                .await
                .unwrap();
                // The unchecked peer: its anchored check runs no statement.
                let mut transaction = bounded_read(&state, &peer_of(KEY, None)).await.unwrap();
                let read: String = sqlx::query_scalar(
                    "SELECT current_setting('lock_timeout') || ' ' \
                       || current_setting('statement_timeout') || ' ' \
                       || current_setting('transaction_isolation') || ' ' \
                       || current_setting('transaction_read_only')",
                )
                .fetch_one(&mut *transaction)
                .await
                .unwrap();
                assert_eq!(read, format!("{inside} repeatable read on"), "{session}");
                end_read(transaction).await.unwrap();
                assert_eq!(session_timeouts(&pool).await, after, "{session}");
            }
            pool.close().await;
            db.drop().await;
        }

        /// Every `GET` reads in a bounded transaction: a session that holds
        /// a lock the read's credential lookup waits for (an `ACCESS
        /// EXCLUSIVE` lock of `admin_credential`, as a migration's) delays
        /// every path of the eighteen read tables
        /// (`crate::admin_http::tests::read_paths`, the forty-one read
        /// routes, checked to be exactly the router's `GET` routes) by the
        /// `lock_timeout`, or by the `statement_timeout` when that is the
        /// shorter, within [200 ms, 2 s) (the S7 note, 2(c)), 503
        /// `auth_unavailable` with `Retry-After: 1`; once the lock is
        /// released, the same read answers (403 here: the probe operator
        /// holds no binding). The session's own `lock_timeout` and
        /// `statement_timeout` are both set to none ([`untimed_pool`]), so
        /// that neither a login role's nor a database's own setting can
        /// answer sooner than the state's bound, and a read the bound
        /// misses waits past the test's guard.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_held_table_lock_bounds_every_read() {
            let db = Db::create().await;
            let bound = Duration::from_millis(200);
            let ceiling = Duration::from_secs(2);
            let long = Duration::from_secs(30);
            let hang = Duration::from_secs(10);
            // Every read table's routes, filled as the router's own tests
            // fill them, and exactly the router's `GET` routes: a read
            // route added to the router, in a table or not, is either
            // covered here or fails this.
            let paths = crate::admin_http::tests::read_paths();
            let mut covered = paths.clone();
            covered.sort();
            let mut routed = crate::admin_http::tests::registered_read_paths();
            routed.sort();
            assert_eq!(covered, routed, "a GET route this test does not read");
            assert_eq!(paths.len(), 41, "a read route added: {paths:?}");
            let pool = untimed_pool(&db, 2).await;
            let state_with = |lock, statement| {
                AdminState::new(pool.clone(), Arc::new(Fixed))
                    .with_ids(Arc::new(SequentialIds::new()))
                    .with_write_timeouts(lock, statement)
            };
            let mut holder = db.pool().begin().await.unwrap();
            sqlx::raw_sql("LOCK TABLE admin_credential IN ACCESS EXCLUSIVE MODE")
                .execute(&mut *holder)
                .await
                .unwrap();
            for (lock, statement) in [(bound, long), (long, bound)] {
                let state = state_with(lock, statement);
                for path in &paths {
                    let start = std::time::Instant::now();
                    let (status, retry, body) =
                        tokio::time::timeout(hang, send(&state, KEY, Method::GET, path, ""))
                            .await
                            .expect("the read waits no longer than its bound");
                    let elapsed = start.elapsed();
                    assert_eq!(
                        (status, retry.as_deref()),
                        (StatusCode::SERVICE_UNAVAILABLE, Some("1")),
                        "{path} {lock:?} {statement:?}"
                    );
                    assert_eq!(body, error("auth_unavailable"), "{path}");
                    assert!(
                        elapsed >= bound && elapsed < ceiling,
                        "{path} {lock:?} {statement:?} {elapsed:?}"
                    );
                }
            }
            holder.rollback().await.unwrap();
            let state = state_with(bound, bound);
            for path in &paths {
                let (status, retry, body) = send(&state, KEY, Method::GET, path, "").await;
                assert_eq!((status, retry), (StatusCode::FORBIDDEN, None), "{path}");
                assert_eq!(body, error("forbidden"), "{path}");
            }
            pool.close().await;
            db.drop().await;
        }

        /// The setup statement does not read the `pg_settings` view:
        /// another session holding `ACCESS EXCLUSIVE` on the view (which the
        /// statement would queue behind, before any timeout is in force, if
        /// it read the view) does not delay it, so the write finishes at
        /// once. This pins the view lock only: for a non-superuser the
        /// function's own visibility check can still take a catalog lock on
        /// `pg_auth_members` (see [`SET_TIMEOUTS`]).
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn the_setup_statement_takes_no_relation_lock() {
            let db = Db::create().await;
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(10))
                .connect_with(
                    PgConnectOptions::from_str(&db.admin_url)
                        .unwrap()
                        .database(&db.name),
                )
                .await
                .unwrap();
            let mut holder = PgConnection::connect_with(
                &PgConnectOptions::from_str(&db.admin_url)
                    .unwrap()
                    .database(&db.name),
            )
            .await
            .unwrap();
            sqlx::query("BEGIN").execute(&mut holder).await.unwrap();
            sqlx::query("LOCK TABLE pg_catalog.pg_settings IN ACCESS EXCLUSIVE MODE")
                .execute(&mut holder)
                .await
                .unwrap();
            let state = AdminState::new(pool.clone(), Arc::new(Fixed))
                .with_ids(Arc::new(SequentialIds::new()));
            let (status, _, body) =
                tokio::time::timeout(Duration::from_secs(5), create(&state, KEY, "locked"))
                    .await
                    .expect("the write waited behind the lock on the view");
            assert_eq!(status, StatusCode::CREATED, "{body}");
            sqlx::query("ROLLBACK").execute(&mut holder).await.unwrap();
            pool.close().await;
            db.drop().await;
        }

        /// [`SET_TIMEOUTS`] against [`BOUNDS`], the table of
        /// [`effective_bound`]: on a pool of one connection, the session's
        /// own `lock_timeout` and `statement_timeout` (set as a role's or a
        /// database's setting would be, for the session) and the state's
        /// bounds give the transaction the table's bound for each, read
        /// back from `pg_settings` inside the write; after it the session
        /// has its own values again. The statement column takes only the
        /// rows whose values are 0 or at least 2 s, so that no statement of
        /// the write itself is cut, paired in the reverse order so that the
        /// two parameters cannot be swapped unseen.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn the_statement_applies_the_minimum_rule() {
            let db = Db::create().await;
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(10))
                .connect_with(
                    PgConnectOptions::from_str(&db.admin_url)
                        .unwrap()
                        .database(&db.name),
                )
                .await
                .unwrap();
            let state = AdminState::new(pool.clone(), Arc::new(Fixed))
                .with_ids(Arc::new(SequentialIds::new()));
            let statement_rows: Vec<(u64, u64, u64)> = BOUNDS
                .into_iter()
                .filter(|&(session, _, bound)| (session == 0 || session >= 2_000) && bound >= 2_000)
                .rev()
                .collect();
            assert!(statement_rows.len() >= 4, "{statement_rows:?}");
            let millis = |configured: u64| Duration::from_millis(configured);
            for (index, (lock_session, lock_configured, lock_bound)) in
                BOUNDS.into_iter().enumerate()
            {
                let (statement_session, statement_configured, statement_bound) =
                    statement_rows[index % statement_rows.len()];
                // Both numbers come from the table: digits only.
                sqlx::raw_sql(AssertSqlSafe(format!(
                    "SET lock_timeout = {lock_session}; \
                     SET statement_timeout = {statement_session}"
                )))
                .execute(&pool)
                .await
                .unwrap();
                let bounded = state
                    .clone()
                    .with_write_timeouts(millis(lock_configured), millis(statement_configured));
                let (status, _, body) = create(&bounded, KEY, "timeout-millis").await;
                assert_eq!(status, StatusCode::CREATED, "{body}");
                let case = format!(
                    "lock {lock_session} {lock_configured}, \
                     statement {statement_session} {statement_configured}"
                );
                assert_eq!(
                    body["object"]["timeouts"],
                    format!("{lock_bound} {statement_bound}"),
                    "{case}"
                );
                assert_eq!(
                    body["object"]["timeouts"],
                    format!(
                        "{} {}",
                        effective_bound(lock_session, lock_configured),
                        effective_bound(statement_session, statement_configured)
                    ),
                    "{case}"
                );
                let session: String = sqlx::query_scalar(
                    "SELECT l.setting || ' ' || s.setting \
                     FROM pg_settings l, pg_settings s \
                     WHERE l.name = 'lock_timeout' AND s.name = 'statement_timeout'",
                )
                .fetch_one(&pool)
                .await
                .unwrap();
                assert_eq!(
                    session,
                    format!("{lock_session} {statement_session}"),
                    "{case}"
                );
            }
            assert_eq!(
                rows(&pool, "timeout-millis").await,
                i64::try_from(BOUNDS.len()).unwrap()
            );
            pool.close().await;
            db.drop().await;
        }

        /// A statement that runs past the `statement_timeout`, waiting for
        /// no lock, is 503 `auth_unavailable` with `Retry-After: 1`, not
        /// before the bound, and the call's insert is rolled back; a
        /// `lock_timeout` shorter than the statement does not cut it. The
        /// pool's sessions have no timeouts of their own ([`Db::create`]),
        /// so the state's bounds are the transaction's.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_statement_past_the_statement_timeout_is_503_and_writes_nothing() {
            let db = Db::create().await;
            let base = state_of(&db);
            let short_statement = base
                .clone()
                .with_write_timeouts(Duration::from_secs(10), Duration::from_millis(100));
            let start = std::time::Instant::now();
            let (status, retry, body) = create(&short_statement, KEY, "sleep").await;
            let elapsed = start.elapsed();
            assert_eq!(
                (status, retry.as_deref()),
                (StatusCode::SERVICE_UNAVAILABLE, Some("1"))
            );
            assert_eq!(body, error("auth_unavailable"));
            assert!(elapsed >= Duration::from_millis(100), "{elapsed:?}");
            assert_eq!(rows(db.pool(), "sleep").await, 0);

            let short_lock =
                base.with_write_timeouts(Duration::from_millis(100), Duration::from_secs(10));
            let (status, _, body) = create(&short_lock, KEY, "sleep").await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            assert_eq!(rows(db.pool(), "sleep").await, 1);
            db.drop().await;
        }

        /// The timeouts are set before the credential check: a session
        /// that holds a lock the check's read waits for (an `ACCESS
        /// EXCLUSIVE` lock of `admin_credential`, as a migration's) delays
        /// the write by the `lock_timeout` only, 503 `auth_unavailable`
        /// with `Retry-After: 1`, and nothing is written; once the lock is
        /// released, the same write applies. The session's own timeouts
        /// are set to none ([`untimed_pool`]), so that a login role's or a
        /// database's setting cannot answer first.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_held_table_lock_bounds_the_credential_check() {
            let db = Db::create().await;
            let bound = Duration::from_millis(150);
            let pool = untimed_pool(&db, 2).await;
            let state = AdminState::new(pool.clone(), Arc::new(Fixed))
                .with_ids(Arc::new(SequentialIds::new()))
                .with_write_timeouts(bound, Duration::from_secs(10));
            let mut holder = db.pool().begin().await.unwrap();
            sqlx::raw_sql("LOCK TABLE admin_credential IN ACCESS EXCLUSIVE MODE")
                .execute(&mut *holder)
                .await
                .unwrap();
            let start = std::time::Instant::now();
            let (status, retry, body) =
                tokio::time::timeout(Duration::from_secs(10), create(&state, KEY, "locked"))
                    .await
                    .expect("the credential check waits no longer than the lock_timeout");
            let elapsed = start.elapsed();
            assert_eq!(
                (status, retry.as_deref()),
                (StatusCode::SERVICE_UNAVAILABLE, Some("1"))
            );
            assert_eq!(body, error("auth_unavailable"));
            assert!(elapsed >= bound, "{elapsed:?}");
            holder.rollback().await.unwrap();
            assert_eq!(rows(db.pool(), "locked").await, 0);
            let (status, _, body) = create(&state, KEY, "locked").await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            assert_eq!(rows(db.pool(), "locked").await, 1);
            pool.close().await;
            db.drop().await;
        }

        /// `ten_a`'s `trust_admin`: the requester of the approval tests.
        const KEY_TRUST: &str = "key_adm_trust";
        /// An instance `security_admin`: their approver.
        const KEY_SEC: &str = "key_adm_sec";
        /// The keyset version create of `ten_a`'s keyset `ks_1`.
        const VERSIONS: &str = "/admin/v1/tenants/ten_a/keysets/ks_1/versions";

        /// The approval tests' rows, besides [`seed`]'s (plain SQL, as
        /// there): the policy row with the gate on, the tenant `ten_a` and
        /// its keyset `ks_1`, and the operators of [`KEY_TRUST`] and
        /// [`KEY_SEC`], each with its binding.
        async fn seed_approval(pool: &PgPool) {
            sqlx::raw_sql(
                "INSERT INTO instance_security_policy \
                   (instance_id, widening_second_approver, single_actor_mode) \
                   VALUES ('019a9f3c-5b2e-7c41-9d8e-0123456789ab', true, false); \
                 INSERT INTO tenant (id, name, secret_namespace, status) \
                   VALUES ('ten_a', 'Tenant A', 'ns_a', 'enabled'); \
                 INSERT INTO trust_keyset (id, tenant_id, name, status) \
                   VALUES ('ks_1', 'ten_a', 'keyset-1', 'enabled'); \
                 INSERT INTO admin_identity (id, status, created_at) VALUES \
                   ('adm_trust', 'enabled', timestamptz 'epoch' + interval '1790000000 seconds'), \
                   ('adm_sec', 'enabled', timestamptz 'epoch' + interval '1790000000 seconds'); \
                 INSERT INTO admin_credential \
                   (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) VALUES \
                   ('crd_adm_trust', 'adm_trust', 'key_adm_trust', 'ed25519', \
                    'deployment/operator-ca', 'enabled'), \
                   ('crd_adm_sec', 'adm_sec', 'key_adm_sec', 'ed25519', \
                    'deployment/operator-ca', 'enabled'); \
                 INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) VALUES \
                   ('rb_adm_trust', 'adm_trust', 'trust_admin', 'ten_a', 'enabled'), \
                   ('rb_adm_sec', 'adm_sec', 'security_admin', NULL, 'enabled');",
            )
            .execute(pool)
            .await
            .unwrap();
        }

        /// A keyset version create's body: the RFC 7517 appendix A.1 P-256
        /// key, enabled from a minute before [`AT`], acknowledged.
        fn version_body() -> String {
            serde_json::json!({
                "public_jwks": {"keys": [{
                    "kty": "EC", "kid": "k1", "crv": "P-256",
                    "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
                    "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
                }]},
                "effective_at": (AT - 60) * 1_000_000,
                "expires_at": null,
                "status": "enabled",
                "provenance": {"supplied_by": "operator", "via": ["upload"]},
                "acknowledge_widening": true,
            })
            .to_string()
        }

        /// A keyset version create by [`KEY_TRUST`] under the gate, pending
        /// (202): its approve path and the approve's body.
        async fn pending_create(state: &AdminState) -> (String, String) {
            let (status, _, body) =
                send(state, KEY_TRUST, Method::POST, VERSIONS, &version_body()).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            approval_of(&body)
        }

        /// The approve path and body of the pending operation of `body`, a
        /// 202's.
        fn approval_of(body: &serde_json::Value) -> (String, String) {
            let operation = &body["operation"];
            let approve = format!(
                "/admin/v1/tenants/ten_a/operations/{}/approve",
                operation["id"].as_str().unwrap()
            );
            let echo = serde_json::json!({
                "request_digest": operation["request_digest"],
                "expected_revision": operation["expected_revision"],
            });
            (approve, echo.to_string())
        }

        /// The reads a write runs before its transaction are bounded (the
        /// S7 note, 2(c)): while a session holds a table they read in
        /// `ACCESS EXCLUSIVE` mode (as a migration would; they wait for no
        /// row lock), each answers 503 `auth_unavailable` with
        /// `Retry-After: 1` by the `lock_timeout`, or by the
        /// `statement_timeout` when that is the shorter, within
        /// [200 ms, 2 s): `admin_credential` holds the credential check
        /// ([`authenticate`]) of the approve and of a keyset version create;
        /// `admin_role_binding` (the approver's lookup) and
        /// `administrative_operation` (the operation's state) hold only the
        /// approve's approval reads, after its credential check. Once the
        /// lock is released, the approve applies and a create is pending
        /// again. The session's own timeouts are set to none
        /// ([`untimed_pool`]), so that a login role's or a database's
        /// setting cannot answer first, and a read the bound misses waits
        /// past the test's guard. The approve of an enabled version parses
        /// the keyset's stored versions on the process-wide in-transaction
        /// pool, so the test holds `trust::keyset`'s lock of those pools
        /// throughout (its `STATICS` hazard), or a test of that module
        /// holding every permit in the same process makes it
        /// `ValidationBusy`.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_held_table_lock_bounds_the_reads_before_the_write() {
            let (_statics, _) = crate::trust::keyset::stage_a_pool().await;
            let db = Db::create().await;
            seed_approval(db.pool()).await;
            let bound = Duration::from_millis(200);
            let ceiling = Duration::from_secs(2);
            let long = Duration::from_secs(30);
            let hang = Duration::from_secs(10);
            let pool = untimed_pool(&db, 2).await;
            // One generator for every state of the test: the approve's IDs
            // follow the pending create's.
            let base = AdminState::new(pool.clone(), Arc::new(Fixed))
                .with_ids(Arc::new(SequentialIds::new()));
            let (approve, echo) = pending_create(&base).await;
            let version = version_body();
            let approving = (KEY_SEC, approve.as_str(), echo.as_str());
            let creating = (KEY_TRUST, VERSIONS, version.as_str());
            for (table, requests) in [
                ("admin_credential", vec![approving, creating]),
                ("admin_role_binding", vec![approving]),
                ("administrative_operation", vec![approving]),
            ] {
                let mut holder = db.pool().begin().await.unwrap();
                // The table's name is one of the three above.
                sqlx::raw_sql(AssertSqlSafe(format!(
                    "LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"
                )))
                .execute(&mut *holder)
                .await
                .unwrap();
                for (lock, statement) in [(bound, long), (long, bound)] {
                    let state = base.clone().with_write_timeouts(lock, statement);
                    for &(key, path, body) in &requests {
                        let start = std::time::Instant::now();
                        let (status, retry, answer) =
                            tokio::time::timeout(hang, send(&state, key, Method::POST, path, body))
                                .await
                                .expect("the read waits no longer than its bound");
                        let elapsed = start.elapsed();
                        let case = format!("{table} {path} {lock:?} {statement:?}");
                        assert_eq!(
                            (status, retry.as_deref()),
                            (StatusCode::SERVICE_UNAVAILABLE, Some("1")),
                            "{case} {answer}"
                        );
                        assert_eq!(answer, error("auth_unavailable"), "{case}");
                        assert!(elapsed >= bound && elapsed < ceiling, "{case} {elapsed:?}");
                    }
                }
                holder.rollback().await.unwrap();
            }
            let (status, retry, answer) = send(&base, KEY_SEC, Method::POST, &approve, &echo).await;
            assert_eq!((status, retry), (StatusCode::OK, None), "{answer}");
            assert_eq!(answer["result"], "applied");
            let (status, _, answer) =
                send(&base, KEY_TRUST, Method::POST, VERSIONS, &version).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
            pool.close().await;
            db.drop().await;
        }

        /// `work` (a request, or a library call) on `pool`, a pool of one
        /// connection, run while every permit of `stage_a` (Stage A's pool,
        /// taken by the caller with `trust::keyset`'s `stage_a_pool`, whose
        /// lock it holds) is held: once `work` is queued on Stage A's
        /// semaphore (`trust::keyset`'s `STAGE_A_ACQUIRES` tells the test),
        /// the pool's one connection is free, back at the session's own
        /// settings (none, [`untimed_pool`], not a read transaction's
        /// bounds), and no session of the database is in a transaction:
        /// `work` holds no connection, snapshot or lock while it waits. Then
        /// the permits are released, and `work`'s output is returned.
        async fn while_stage_a_is_held<T: Send + 'static>(
            stage_a: &'static tokio::sync::Semaphore,
            pool: &PgPool,
            work: impl Future<Output = T> + Send + 'static,
        ) -> T {
            use crate::trust::keyset::{STAGE_A_ACQUIRES, VALIDATION_WORKERS};

            let hang = Duration::from_secs(10);
            let workers = u32::try_from(VALIDATION_WORKERS).unwrap();
            let held = tokio::time::timeout(hang, stage_a.acquire_many(workers))
                .await
                .expect("Stage A has fewer permits than its workers")
                .unwrap();
            let (acquires, mut acquiring) = tokio::sync::mpsc::unbounded_channel();
            let working = tokio::spawn(STAGE_A_ACQUIRES.scope(acquires, work));
            tokio::time::timeout(hang, acquiring.recv())
                .await
                .expect("the work never waited for Stage A")
                .expect("the work ended without waiting for Stage A");
            assert!(!working.is_finished(), "the work parsed without a permit");
            let mut connection = tokio::time::timeout(Duration::from_secs(2), pool.acquire())
                .await
                .expect("the work holds the pool's one connection while it waits for Stage A")
                .unwrap();
            let (timeouts, in_transaction): (String, i64) = sqlx::query_as(
                "SELECT current_setting('lock_timeout') || ' ' \
                   || current_setting('statement_timeout'), \
                   (SELECT count(*) FROM pg_stat_activity \
                     WHERE datname = current_database() AND backend_type = 'client backend' \
                       AND xact_start IS NOT NULL AND pid <> pg_backend_pid())",
            )
            .fetch_one(&mut *connection)
            .await
            .unwrap();
            assert_eq!(timeouts, "0 0");
            assert_eq!(in_transaction, 0, "a session is in a transaction");
            drop(connection);
            drop(held);
            tokio::time::timeout(hang, working)
                .await
                .expect("the work hangs with Stage A's permits free")
                .unwrap()
        }

        /// The reads before a write's transaction end before Stage A (the S7
        /// note, 2(c)), as [`while_stage_a_is_held`] checks: a keyset
        /// version create's credential check ([`authenticate`]) before its
        /// upload is validated (pending, 202, under the gate); the library's
        /// public `prepare_approval` of that pending create, on the
        /// same one-connection pool, which releases its connection before
        /// the plan's projection is parsed; and the approve's credential
        /// check and approval reads before that parse (200). Afterwards the
        /// session's settings are its own again. The test holds
        /// `trust::keyset`'s lock of the process-wide pools throughout (its
        /// `STATICS` hazard: the approve parses the stored versions on the
        /// in-transaction pool).
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn the_reads_before_the_write_end_before_stage_a() {
            use crate::jwk::DEFAULT_ALLOWED_ALGORITHMS;
            use crate::operation::{ApprovalScope, Clock, OperationKind, prepare_approval};

            let (_statics, stage_a) = crate::trust::keyset::stage_a_pool().await;
            let db = Db::create().await;
            seed_approval(db.pool()).await;
            let pool = untimed_pool(&db, 1).await;
            let state = AdminState::new(pool.clone(), Arc::new(Fixed))
                .with_ids(Arc::new(SequentialIds::new()));
            let creating = {
                let state = state.clone();
                async move { send(&state, KEY_TRUST, Method::POST, VERSIONS, &version_body()).await }
            };
            let (status, retry, answer) = while_stage_a_is_held(stage_a, &pool, creating).await;
            assert_eq!((status, retry), (StatusCode::ACCEPTED, None), "{answer}");
            let operation_id = answer["operation"]["id"].as_str().unwrap().to_owned();
            let (approve, echo) = approval_of(&answer);

            let preparing = {
                let pool = pool.clone();
                async move {
                    prepare_approval(
                        &pool,
                        KEY_SEC,
                        ApprovalScope::Tenant("ten_a"),
                        &operation_id,
                        DEFAULT_ALLOWED_ALGORITHMS,
                        Fixed.now(),
                    )
                    .await
                }
            };
            let prepared = while_stage_a_is_held(stage_a, &pool, preparing)
                .await
                .unwrap();
            assert_eq!(prepared.kind(), OperationKind::TrustKeysetVersionCreate);

            let approving = {
                let state = state.clone();
                async move { send(&state, KEY_SEC, Method::POST, &approve, &echo).await }
            };
            let (status, retry, answer) = while_stage_a_is_held(stage_a, &pool, approving).await;
            assert_eq!((status, retry), (StatusCode::OK, None), "{answer}");
            assert_eq!(answer["result"], "applied");
            assert_eq!(session_timeouts(&pool).await, "0 0");
            pool.close().await;
            db.drop().await;
        }

        /// The `trust_anchor_ref` of every credential [`seed`] and
        /// [`seed_approval`] enroll.
        const ANCHOR: &str = "deployment/operator-ca";

        /// Reference sets that do not hold [`ANCHOR`]: none at all; the
        /// reference with one byte changed (a letter's case, the last
        /// letter, a trailing or leading space, a NUL); a prefix of it and a
        /// reference it prefixes; several, none of them it.
        const MISMATCHED: [&[&str]; 10] = [
            &[],
            &["deployment/operator-CA"],
            &["Deployment/operator-ca"],
            &["deployment/operator-cb"],
            &["deployment/operator-ca "],
            &[" deployment/operator-ca"],
            &["deployment/operator-c\0"],
            &["deployment/operator-c"],
            &["deployment/operator-ca/next"],
            &["deployment/other-ca", "deployment/operator-c", "deployment"],
        ];

        /// Reference sets that hold [`ANCHOR`], alone or among others.
        const MATCHING: [&[&str]; 3] = [
            &[ANCHOR],
            &["deployment/other-ca", ANCHOR],
            &[ANCHOR, "deployment/operator-CA", "deployment/operator-c"],
        ];

        /// The policy row at its defaults (every key allowed, the gate
        /// off), for the anchored tests that do not run [`seed_approval`]:
        /// the anchored check reads the credential's key against the row,
        /// and a checked peer is 503 without one.
        async fn seed_policy(pool: &PgPool) {
            sqlx::raw_sql(
                "INSERT INTO instance_security_policy (instance_id) \
                   VALUES ('019a9f3c-5b2e-7c41-9d8e-0123456789ab')",
            )
            .execute(pool)
            .await
            .unwrap();
        }

        /// The peer `identity` whose chain verified under `refs`, or, for
        /// `None`, the fake acceptor's unchecked peer.
        fn peer_of(identity: &str, refs: Option<&[&str]>) -> AdminPeer {
            let request = Request::new(Body::empty());
            let request = match refs {
                None => with_admin_peer(request, identity),
                Some(refs) => with_admin_peer_anchored(request, identity, refs),
            };
            request
                .extensions()
                .get::<AdminPeer>()
                .cloned()
                .expect("the fake acceptor sets the peer")
        }

        /// The anchored check of a write ([`run_write`], in the write's
        /// transaction, before its credential check; the S7 note, item 7):
        /// a peer whose credential's `trust_anchor_ref` is not byte for
        /// byte one of the references its chain verified under
        /// ([`MISMATCHED`]) is 401 `unauthenticated`, the bytes of no peer,
        /// before any ID is generated or the call runs, and nothing is
        /// written; a set that holds it ([`MATCHING`]) writes, as the
        /// unchecked peer does. The reference compared is the credential's
        /// own, the one the peer's identity names: a credential under
        /// another reference passes with that one only, also when its
        /// operator holds a second credential under the other (`adm_two`,
        /// whose `key_two_a` is under [`ANCHOR`] and `key_two_b` under
        /// `deployment/other-ca`). A peer with no credential row is 401
        /// whatever its references, the same bytes. A malformed body is 400
        /// from a matching peer and that 401 from a mismatched one, whose
        /// body is not read.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_mismatched_anchor_is_401_before_the_write() {
            let db = Db::create().await;
            seed_policy(db.pool()).await;
            sqlx::raw_sql(
                "INSERT INTO admin_identity (id, status, created_at) VALUES \
                   ('adm_other', 'enabled', timestamptz 'epoch' + interval '1790000000 seconds'), \
                   ('adm_two', 'enabled', timestamptz 'epoch' + interval '1790000000 seconds'); \
                 INSERT INTO admin_credential \
                   (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) VALUES \
                   ('crd_adm_other', 'adm_other', 'key_adm_other', 'ed25519', \
                    'deployment/other-ca', 'enabled'), \
                   ('crd_two_a', 'adm_two', 'key_two_a', 'ed25519', \
                    'deployment/operator-ca', 'enabled'), \
                   ('crd_two_b', 'adm_two', 'key_two_b', 'ed25519', \
                    'deployment/other-ca', 'enabled');",
            )
            .execute(db.pool())
            .await
            .unwrap();
            let state = state_of(&db);
            // The check comes before any ID: a generator that fails at once
            // changes nothing.
            let failing = state_of(&db).with_ids(Arc::new(Failing::after(0)));
            let body = r#"{"name":"anchored","expected_revision":0}"#;
            let refused = |identity: &'static str, refs: &'static [&'static str]| {
                let (state, failing) = (state.clone(), failing.clone());
                async move {
                    for state in [&state, &failing] {
                        let (status, retry, answer) =
                            send_as(state, identity, Some(refs), Method::POST, PROBES, body).await;
                        assert_eq!(
                            (status, retry),
                            (StatusCode::UNAUTHORIZED, None),
                            "{identity} {refs:?}"
                        );
                        assert_eq!(answer, error("unauthenticated"), "{identity} {refs:?}");
                    }
                }
            };
            for refs in MISMATCHED {
                refused(KEY, refs).await;
            }
            refused("key_adm_other", &[ANCHOR]).await;
            refused("key_two_b", &[ANCHOR]).await;
            refused("key_two_a", &["deployment/other-ca"]).await;
            refused("key_unknown", &[ANCHOR]).await;
            refused("key_unknown", &[]).await;
            assert_eq!(rows(db.pool(), "anchored").await, 0);
            // The credential first: a malformed body is 400 only from a
            // matching peer.
            for (refs, expected, code) in [
                (MISMATCHED[0], StatusCode::UNAUTHORIZED, "unauthenticated"),
                (MISMATCHED[1], StatusCode::UNAUTHORIZED, "unauthenticated"),
                (MATCHING[0], StatusCode::BAD_REQUEST, "invalid_request"),
            ] {
                let (status, _, answer) = send_as(
                    &state,
                    KEY,
                    Some(refs),
                    Method::POST,
                    PROBES,
                    r#"{"name":"anchored","expected_revision":0,"unknown":1}"#,
                )
                .await;
                assert_eq!(status, expected, "{refs:?}");
                assert_eq!(answer, error(code), "{refs:?}");
            }

            let written = |identity: &'static str, refs: Option<&'static [&'static str]>| {
                let state = state.clone();
                async move {
                    let (status, retry, answer) =
                        send_as(&state, identity, refs, Method::POST, PROBES, body).await;
                    assert_eq!(
                        (status, retry),
                        (StatusCode::CREATED, None),
                        "{identity} {refs:?} {answer}"
                    );
                    assert_eq!(answer["object"]["by"], identity);
                }
            };
            for refs in MATCHING {
                written(KEY, Some(refs)).await;
            }
            written(KEY, None).await;
            written("key_adm_other", Some(&["deployment/other-ca"])).await;
            written("key_two_a", Some(&[ANCHOR])).await;
            written("key_two_b", Some(&["deployment/other-ca"])).await;
            assert_eq!(
                rows(db.pool(), "anchored").await,
                i64::try_from(MATCHING.len()).unwrap() + 4
            );
            db.drop().await;
        }

        /// A write's anchored check comes before its credential check, in
        /// its transaction ([`run_write`], step 3): while another session
        /// holds `admin_identity` in `ACCESS EXCLUSIVE` mode (which
        /// `authenticate_operator` reads and the anchored check does not),
        /// a peer whose chain verified under another reference is 401
        /// `unauthenticated` at once, without `Retry-After` and well within
        /// the `lock_timeout`, while a [`MATCHING`] peer waits for the lock
        /// and gets 503 `auth_unavailable` with `Retry-After: 1` (so the
        /// lock does hold the credential check). Had the anchor been checked
        /// after the credential, the mismatched peer would get that 503
        /// too. Nothing is written; once the lock is released, the
        /// mismatched peer is 401 still and the matching one writes. The
        /// session's own timeouts are none ([`untimed_pool`]).
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_mismatched_anchor_is_401_before_the_write_reads_the_credential() {
            let db = Db::create().await;
            seed_policy(db.pool()).await;
            let bound = Duration::from_millis(200);
            let pool = untimed_pool(&db, 2).await;
            let state = AdminState::new(pool.clone(), Arc::new(Fixed))
                .with_ids(Arc::new(SequentialIds::new()))
                .with_write_timeouts(bound, Duration::from_secs(30));
            let body = r#"{"name":"ordered","expected_revision":0}"#;
            let mismatched: &[&str] = &["deployment/other-ca"];
            let mut holder = db.pool().begin().await.unwrap();
            sqlx::raw_sql("LOCK TABLE admin_identity IN ACCESS EXCLUSIVE MODE")
                .execute(&mut *holder)
                .await
                .unwrap();
            let (status, retry, answer) = tokio::time::timeout(
                Duration::from_secs(10),
                send_as(&state, KEY, Some(mismatched), Method::POST, PROBES, body),
            )
            .await
            .expect("the anchored check waits for no lock");
            // The 401 alone shows no wait on the lock: a read blocked on it
            // answers 503 after the bound, so no timing assertion is needed.
            assert_eq!(
                (status, retry),
                (StatusCode::UNAUTHORIZED, None),
                "{answer}"
            );
            assert_eq!(answer, error("unauthenticated"));
            let start = std::time::Instant::now();
            let (status, retry, answer) = tokio::time::timeout(
                Duration::from_secs(10),
                send_as(&state, KEY, Some(&[ANCHOR]), Method::POST, PROBES, body),
            )
            .await
            .expect("the credential check waits no longer than the lock_timeout");
            assert_eq!(
                (status, retry.as_deref()),
                (StatusCode::SERVICE_UNAVAILABLE, Some("1")),
                "{answer}"
            );
            assert_eq!(answer, error("auth_unavailable"));
            assert!(start.elapsed() >= bound, "{:?}", start.elapsed());
            holder.rollback().await.unwrap();
            assert_eq!(rows(db.pool(), "ordered").await, 0);
            let (status, _, _) =
                send_as(&state, KEY, Some(mismatched), Method::POST, PROBES, body).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            let (status, _, answer) =
                send_as(&state, KEY, Some(&[ANCHOR]), Method::POST, PROBES, body).await;
            assert_eq!(status, StatusCode::CREATED, "{answer}");
            assert_eq!(rows(db.pool(), "ordered").await, 1);
            pool.close().await;
            db.drop().await;
        }

        /// [`AdminPeer::check_anchor`] on its own: a checked peer passes only
        /// with its credential's own reference; a peer with no credential
        /// row is refused, never passed on to the caller's check; the
        /// unchecked peer passes, with no statement (it passes on a closed
        /// connection too). The credential's key is read against the
        /// policy row in the same statement (slice 4 of the signature
        /// algorithm policy): with no row, a checked peer whose reference
        /// matches is 503 `auth_unavailable` (a mismatched or unknown one is
        /// 401 still); with its key `blocked`, it is 401, the bytes of a
        /// mismatch, while a credential on another key passes; with its
        /// key `refused` or `flagged`, it passes (they refuse a new use
        /// only). The unchecked peer passes whatever the row.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn the_anchored_check_refuses_a_missing_credential() {
            let db = Db::create().await;
            sqlx::raw_sql(
                "INSERT INTO admin_credential \
                   (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
                   VALUES ('crd_adm_p256', 'adm_probe', 'key_adm_p256', 'p256', \
                   'deployment/operator-ca', 'enabled');",
            )
            .execute(db.pool())
            .await
            .unwrap();
            let mut connection = db.pool().acquire().await.unwrap();
            let unavailable = Err(AdminHttpError::retry(ErrorCode::AuthUnavailable));
            for (identity, refs, expected) in [
                (KEY, Some(&[ANCHOR][..]), unavailable),
                ("key_adm_p256", Some(&[ANCHOR][..]), unavailable),
                (
                    KEY,
                    Some(&["deployment/other-ca"][..]),
                    Err(AdminHttpError::UNAUTHENTICATED),
                ),
                (
                    "key_unknown",
                    Some(&[ANCHOR][..]),
                    Err(AdminHttpError::UNAUTHENTICATED),
                ),
                (KEY, None, Ok(())),
            ] {
                let peer = peer_of(identity, refs);
                assert_eq!(
                    peer.check_anchor(&mut connection).await,
                    expected,
                    "no row: {identity} {refs:?}"
                );
            }
            seed_policy(db.pool()).await;
            for (identity, refs, expected) in [
                (KEY, Some(&[ANCHOR][..]), Ok(())),
                (
                    KEY,
                    Some(&["deployment/other-ca"][..]),
                    Err(AdminHttpError::UNAUTHENTICATED),
                ),
                (KEY, Some(&[][..]), Err(AdminHttpError::UNAUTHENTICATED)),
                (
                    "key_unknown",
                    Some(&[ANCHOR][..]),
                    Err(AdminHttpError::UNAUTHENTICATED),
                ),
                (
                    "key_unknown",
                    Some(&[][..]),
                    Err(AdminHttpError::UNAUTHENTICATED),
                ),
                (
                    "",
                    Some(&[ANCHOR][..]),
                    Err(AdminHttpError::UNAUTHENTICATED),
                ),
                (KEY, None, Ok(())),
                ("key_unknown", None, Ok(())),
            ] {
                let peer = peer_of(identity, refs);
                assert_eq!(
                    peer.check_anchor(&mut connection).await,
                    expected,
                    "{identity} {refs:?}"
                );
            }
            let blocked = Err(AdminHttpError::UNAUTHENTICATED);
            for (policy, ed25519, p256) in [
                ("ed25519=blocked", blocked, Ok(())),
                ("p256=blocked", Ok(()), blocked),
                ("ed25519=refused,p256=flagged", Ok(()), Ok(())),
                ("ed25519=blocked,p256=blocked", blocked, blocked),
            ] {
                let text = crate::algorithm_policy::AlgorithmPolicy::parse_setting(policy)
                    .unwrap()
                    .canonical();
                sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
                    .bind(&text)
                    .execute(db.pool())
                    .await
                    .unwrap();
                for (identity, refs, expected) in [
                    (KEY, Some(&[ANCHOR][..]), ed25519),
                    ("key_adm_p256", Some(&[ANCHOR][..]), p256),
                    (KEY, Some(&[][..]), Err(AdminHttpError::UNAUTHENTICATED)),
                    (
                        "key_unknown",
                        Some(&[ANCHOR][..]),
                        Err(AdminHttpError::UNAUTHENTICATED),
                    ),
                    (KEY, None, Ok(())),
                    ("key_adm_p256", None, Ok(())),
                ] {
                    let peer = peer_of(identity, refs);
                    assert_eq!(
                        peer.check_anchor(&mut connection).await,
                        expected,
                        "{policy}: {identity} {refs:?}"
                    );
                }
            }
            drop(connection);
            db.drop().await;
        }

        /// The race a missing row would open (review of PR 360): a write's
        /// transaction is `READ COMMITTED`, so each statement takes a new
        /// snapshot. Another session inserts an operator and a credential
        /// under `deployment/other-ca` and, holding `admin_identity` in
        /// `ACCESS EXCLUSIVE` mode, keeps both uncommitted while a write
        /// by that credential's identity, from a peer whose chain verified
        /// under [`ANCHOR`] only, starts. The anchored check finds no row
        /// and refuses it: 401, nothing written, also once the other session
        /// commits. (Had the check passed the missing row on,
        /// `authenticate_operator`, which reads `admin_identity`, would wait
        /// for the lock, see the committed credential and authenticate it,
        /// 201, its anchor never compared.) Then the same write is 401 by
        /// its anchor and 201 under the credential's own reference.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_credential_committed_after_the_check_is_not_authenticated() {
            let db = Db::create().await;
            seed_policy(db.pool()).await;
            let pool = untimed_pool(&db, 2).await;
            let state = AdminState::new(pool.clone(), Arc::new(Fixed))
                .with_ids(Arc::new(SequentialIds::new()));
            let body = r#"{"name":"raced","expected_revision":0}"#;
            let mut racer = db.pool().begin().await.unwrap();
            sqlx::raw_sql(
                "LOCK TABLE admin_identity IN ACCESS EXCLUSIVE MODE; \
                 INSERT INTO admin_identity (id, status, created_at) \
                   VALUES ('adm_racer', 'enabled', timestamptz 'epoch' + interval '1790000000 seconds'); \
                 INSERT INTO admin_credential \
                   (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
                   VALUES ('crd_racer', 'adm_racer', 'key_racer', 'ed25519', \
                   'deployment/other-ca', 'enabled');",
            )
            .execute(&mut *racer)
            .await
            .unwrap();
            let request = {
                let state = state.clone();
                tokio::spawn(async move {
                    send_as(
                        &state,
                        "key_racer",
                        Some(&[ANCHOR]),
                        Method::POST,
                        PROBES,
                        body,
                    )
                    .await
                })
            };
            // Until the write ends or waits for the lock (a session of the
            // database waiting for a lock: only the write can be).
            let observer = db.pool().clone();
            let waiting = async {
                loop {
                    let waiters: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM pg_stat_activity \
                         WHERE datname = current_database() AND wait_event_type = 'Lock'",
                    )
                    .fetch_one(&observer)
                    .await
                    .unwrap();
                    if waiters > 0 || request.is_finished() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(10), waiting)
                .await
                .expect("the write neither ended nor waited for the lock");
            // Let a write that waits reach its next statement's snapshot
            // after the commit.
            racer.commit().await.unwrap();
            let (status, retry, answer) = tokio::time::timeout(Duration::from_secs(10), request)
                .await
                .expect("the write hangs")
                .unwrap();
            assert_eq!(
                (status, retry),
                (StatusCode::UNAUTHORIZED, None),
                "{answer}"
            );
            assert_eq!(answer, error("unauthenticated"));
            assert_eq!(rows(db.pool(), "raced").await, 0);

            let (status, _, _) = send_as(
                &state,
                "key_racer",
                Some(&[ANCHOR]),
                Method::POST,
                PROBES,
                body,
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            let (status, _, answer) = send_as(
                &state,
                "key_racer",
                Some(&["deployment/other-ca"]),
                Method::POST,
                PROBES,
                body,
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{answer}");
            assert_eq!(rows(db.pool(), "raced").await, 1);
            pool.close().await;
            db.drop().await;
        }

        /// The anchored check runs inside the request's bounded transaction
        /// (the S7 note, 2(c)): with a checked peer, whose check is the
        /// first statement to read `admin_credential`, a session holding
        /// that table in `ACCESS EXCLUSIVE` mode holds each entry no longer
        /// than the `lock_timeout`, 503 `auth_unavailable` with
        /// `Retry-After: 1` within [200 ms, 2 s): a write ([`run_write`]),
        /// every read path, a keyset version create ([`authenticate`]),
        /// and [`authenticate`] and the approval reads called on their own.
        /// The session's own timeouts are none ([`untimed_pool`]), so a
        /// check run outside the bounded transaction would wait past the
        /// test's guard. Nothing is written; once the lock is released the
        /// same requests answer as before. The test holds `trust::keyset`'s
        /// lock of the process-wide pools (the pending create).
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_held_table_lock_bounds_the_anchored_check() {
            use crate::admin_http::approvals::read_approval;
            use crate::operation::ApprovalScope;

            let (_statics, _) = crate::trust::keyset::stage_a_pool().await;
            let db = Db::create().await;
            seed_approval(db.pool()).await;
            let bound = Duration::from_millis(200);
            let ceiling = Duration::from_secs(2);
            let hang = Duration::from_secs(10);
            let pool = untimed_pool(&db, 2).await;
            let state = AdminState::new(pool.clone(), Arc::new(Fixed))
                .with_ids(Arc::new(SequentialIds::new()));
            let (approve, _) = pending_create(&state).await;
            let operation_id = approve
                .trim_start_matches("/admin/v1/tenants/ten_a/operations/")
                .trim_end_matches("/approve")
                .to_owned();
            let state = state.with_write_timeouts(bound, Duration::from_secs(30));
            let before = written(db.pool()).await;
            let version = version_body();
            let probe = r#"{"name":"locked","expected_revision":0}"#;
            let mut requests = vec![
                (KEY, Method::POST, PROBES.to_owned(), probe.to_owned()),
                (
                    KEY_TRUST,
                    Method::POST,
                    VERSIONS.to_owned(),
                    version.clone(),
                ),
            ];
            for path in crate::admin_http::tests::read_paths() {
                requests.push((KEY_SEC, Method::GET, path, String::new()));
            }
            let mut holder = db.pool().begin().await.unwrap();
            sqlx::raw_sql("LOCK TABLE admin_credential IN ACCESS EXCLUSIVE MODE")
                .execute(&mut *holder)
                .await
                .unwrap();
            let timed = |elapsed: Duration, case: &str| {
                assert!(elapsed >= bound && elapsed < ceiling, "{case} {elapsed:?}");
            };
            for (key, method, path, body) in &requests {
                let start = std::time::Instant::now();
                let (status, retry, answer) = tokio::time::timeout(
                    hang,
                    send_as(&state, key, Some(&[ANCHOR]), method.clone(), path, body),
                )
                .await
                .expect("the anchored check waits no longer than its bound");
                assert_eq!(
                    (status, retry.as_deref()),
                    (StatusCode::SERVICE_UNAVAILABLE, Some("1")),
                    "{path} {answer}"
                );
                assert_eq!(answer, error("auth_unavailable"), "{path}");
                timed(start.elapsed(), path);
            }
            let peer = peer_of(KEY_SEC, Some(&[ANCHOR]));
            let start = std::time::Instant::now();
            let checked = tokio::time::timeout(hang, authenticate(&state, &peer))
                .await
                .expect("the credential check waits no longer than its bound");
            assert_eq!(
                checked.map_err(|err| (err.code(), err.retry_after())),
                Err((ErrorCode::AuthUnavailable, Some(1)))
            );
            timed(start.elapsed(), "authenticate");
            let start = std::time::Instant::now();
            let read = tokio::time::timeout(
                hang,
                read_approval(&state, &peer, ApprovalScope::Tenant("ten_a"), &operation_id),
            )
            .await
            .expect("the approval reads wait no longer than their bound");
            assert_eq!(
                read.map(drop)
                    .map_err(|err| (err.code(), err.retry_after())),
                Err((ErrorCode::AuthUnavailable, Some(1)))
            );
            timed(start.elapsed(), "read_approval");
            holder.rollback().await.unwrap();
            assert_eq!(written(db.pool()).await, before);
            assert_eq!(rows(db.pool(), "locked").await, 0);
            let (status, _, answer) =
                send_as(&state, KEY, Some(&[ANCHOR]), Method::POST, PROBES, probe).await;
            assert_eq!(status, StatusCode::CREATED, "{answer}");
            assert_eq!(authenticate(&state, &peer).await, Ok(()));
            pool.close().await;
            db.drop().await;
        }

        /// The anchored check of every read (in its bounded read
        /// transaction, `bounded_read`, which runs it before the caller
        /// reads anything, so before the binding: [`read_as`] for the operator,
        /// keyset version, trust source and policy reads,
        /// `read_as_any_binding` for the instance-identity read, and the
        /// operation reads before the library's authorization): on every
        /// `GET` route of the router
        /// (`crate::admin_http::tests::registered_read_paths`), a
        /// [`MISMATCHED`] peer is 401 `unauthenticated` where the probe
        /// operator's missing binding answers 403 to a [`MATCHING`] or an
        /// unchecked one; and where a binding answers 200 (or the target
        /// 404), a mismatched peer is that 401 all the same, the anchor
        /// first.
        ///
        /// [`read_as`]: crate::admin_http::operations::read_as
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_mismatched_anchor_is_401_before_every_read() {
            // The pending create validates its upload on Stage A.
            let (_statics, _) = crate::trust::keyset::stage_a_pool().await;
            let db = Db::create().await;
            seed_approval(db.pool()).await;
            let state = state_of(&db);
            let (approve, _) = pending_create(&state).await;
            let operation = approve.trim_end_matches("/approve").to_owned();
            // Every `GET` route of the router, from its registration: each
            // reaches the store only through `bounded_read`, which runs the
            // anchored check (pinned in `service/tests/admin_http_private.rs`),
            // and a read route added later is driven here.
            let paths = crate::admin_http::tests::registered_read_paths();
            let checked = |key: &'static str, path: String, expected: StatusCode| {
                let state = state.clone();
                async move {
                    for refs in MISMATCHED {
                        let (status, retry, answer) =
                            send_as(&state, key, Some(refs), Method::GET, &path, "").await;
                        assert_eq!(
                            (status, retry),
                            (StatusCode::UNAUTHORIZED, None),
                            "{key} {path} {refs:?}"
                        );
                        assert_eq!(answer, error("unauthenticated"), "{key} {path} {refs:?}");
                    }
                    for refs in MATCHING.map(Some).into_iter().chain([None]) {
                        let (status, _, answer) =
                            send_as(&state, key, refs, Method::GET, &path, "").await;
                        assert_eq!(status, expected, "{key} {path} {refs:?} {answer}");
                    }
                }
            };
            for path in paths {
                checked(KEY, path, StatusCode::FORBIDDEN).await;
            }
            for (key, path, expected) in [
                (
                    KEY_SEC,
                    "/admin/v1/instance-security-policy".to_owned(),
                    StatusCode::OK,
                ),
                (
                    KEY_SEC,
                    "/admin/v1/instance-identity".to_owned(),
                    StatusCode::OK,
                ),
                (
                    KEY_TRUST,
                    "/admin/v1/instance-identity".to_owned(),
                    StatusCode::OK,
                ),
                (KEY_SEC, "/admin/v1/operators".to_owned(), StatusCode::OK),
                (KEY_SEC, "/admin/v1/operations".to_owned(), StatusCode::OK),
                (
                    KEY_SEC,
                    "/admin/v1/operations/op_1".to_owned(),
                    StatusCode::NOT_FOUND,
                ),
                (
                    KEY_SEC,
                    "/admin/v1/tenants/ten_a/operations".to_owned(),
                    StatusCode::OK,
                ),
                (KEY_SEC, operation.clone(), StatusCode::OK),
                (KEY_TRUST, operation.clone(), StatusCode::OK),
                (KEY_TRUST, VERSIONS.to_owned(), StatusCode::OK),
                (
                    KEY_TRUST,
                    "/admin/v1/tenants/ten_a/trust-sources".to_owned(),
                    StatusCode::OK,
                ),
            ] {
                checked(key, path, expected).await;
            }
            db.drop().await;
        }

        /// Approval reads (`approvals::read_approval`, in the tenant scope
        /// of [`seed_approval`]) that refuse a matching or unchecked peer on
        /// their own, with that refusal: the probe operator, which holds no
        /// binding, on the pending operation `operation_id`, and a tenant
        /// approver on an operation that does not exist.
        fn refused_reads(operation_id: &str) -> [(&'static str, &str, AdminHttpError); 2] {
            [
                (KEY, operation_id, AdminHttpError::FORBIDDEN),
                (KEY_SEC, "op_unknown", AdminHttpError::NOT_FOUND),
            ]
        }

        /// The rows a refused request must not write: keyset versions,
        /// operations and audit events.
        async fn written(pool: &PgPool) -> (i64, i64, i64) {
            sqlx::query_as(
                "SELECT (SELECT count(*) FROM trust_keyset_version), \
                   (SELECT count(*) FROM administrative_operation), \
                   (SELECT count(*) FROM audit_event)",
            )
            .fetch_one(pool)
            .await
            .unwrap()
        }

        /// The anchored check before a write's own transaction (the S7
        /// note, item 7): [`authenticate`], the credential check of the
        /// approve and of a keyset version create, and the approve's
        /// approval reads (`approvals::read_approval`, at
        /// `prepare_approval`'s entry), each called on its own, since the
        /// approve runs both and either would refuse alone; and through the
        /// router, the keyset version create (401 before its upload is
        /// validated: a refused upload is 401 too, and the upload's 400 only
        /// once the check passes), the approve, a reject and a cancel
        /// (through [`run_write`]). A [`MISMATCHED`] peer is 401
        /// `unauthenticated` everywhere, with no version, operation or audit
        /// event written and the operation still pending, also where the
        /// approval reads would refuse on their own ([`refused_reads`]: the
        /// anchor before the approver's lookup and the operation's); a
        /// [`MATCHING`] or an unchecked one passes (or gets the reads' own
        /// refusal); the approve then applies, and a create is pending
        /// again. The test holds `trust::keyset`'s lock of the
        /// process-wide pools (its `STATICS` hazard).
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_mismatched_anchor_is_401_before_the_approval_and_the_upload() {
            use crate::admin_http::approvals::read_approval;
            use crate::operation::ApprovalScope;

            let (_statics, _) = crate::trust::keyset::stage_a_pool().await;
            let db = Db::create().await;
            seed_approval(db.pool()).await;
            let state = state_of(&db);
            let (approve, echo) = pending_create(&state).await;
            let operation_id = approve
                .trim_start_matches("/admin/v1/tenants/ten_a/operations/")
                .trim_end_matches("/approve")
                .to_owned();
            let reject = approve.replace("/approve", "/reject");
            let cancel = approve.replace("/approve", "/cancel");
            let version = version_body();
            let mut no_keys: serde_json::Value = serde_json::from_str(&version).unwrap();
            no_keys["public_jwks"] = serde_json::json!({"keys": []});
            let no_keys = no_keys.to_string();
            let scope = ApprovalScope::Tenant("ten_a");
            let before = written(db.pool()).await;

            for refs in MISMATCHED {
                let requests = [
                    (KEY_TRUST, VERSIONS, version.as_str()),
                    (KEY_TRUST, VERSIONS, no_keys.as_str()),
                    (KEY_SEC, approve.as_str(), echo.as_str()),
                    (KEY_SEC, reject.as_str(), "{}"),
                    (KEY_TRUST, cancel.as_str(), "{}"),
                ];
                for (key, path, body) in requests {
                    let (status, retry, answer) =
                        send_as(&state, key, Some(refs), Method::POST, path, body).await;
                    assert_eq!(
                        (status, retry),
                        (StatusCode::UNAUTHORIZED, None),
                        "{path} {refs:?} {answer}"
                    );
                    assert_eq!(answer, error("unauthenticated"), "{path} {refs:?}");
                }
                for key in [KEY_SEC, KEY_TRUST] {
                    let peer = peer_of(key, Some(refs));
                    assert_eq!(
                        authenticate(&state, &peer).await,
                        Err(AdminHttpError::UNAUTHENTICATED),
                        "{key} {refs:?}"
                    );
                }
                let peer = peer_of(KEY_SEC, Some(refs));
                let read = read_approval(&state, &peer, scope, &operation_id).await;
                assert_eq!(
                    read.err(),
                    Some(AdminHttpError::UNAUTHENTICATED),
                    "{refs:?}"
                );
                // The anchor before any read: where the approval reads
                // would refuse on their own (`refused_reads`), a mismatched
                // peer is 401 all the same.
                for (key, id, _) in refused_reads(&operation_id) {
                    let read = read_approval(&state, &peer_of(key, Some(refs)), scope, id).await;
                    assert_eq!(
                        read.err(),
                        Some(AdminHttpError::UNAUTHENTICATED),
                        "{key} {id} {refs:?}"
                    );
                }
            }
            assert_eq!(written(db.pool()).await, before);

            for refs in MATCHING.map(Some).into_iter().chain([None]) {
                for key in [KEY_SEC, KEY_TRUST] {
                    let peer = peer_of(key, refs);
                    assert_eq!(authenticate(&state, &peer).await, Ok(()), "{refs:?}");
                }
                let peer = peer_of(KEY_SEC, refs);
                let read = read_approval(&state, &peer, scope, &operation_id).await;
                assert_eq!(read.err(), None, "{refs:?}");
                for (key, id, refusal) in refused_reads(&operation_id) {
                    let read = read_approval(&state, &peer_of(key, refs), scope, id).await;
                    assert_eq!(read.err(), Some(refusal), "{key} {id} {refs:?}");
                }
                let (status, _, answer) =
                    send_as(&state, KEY_TRUST, refs, Method::POST, VERSIONS, &no_keys).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{refs:?} {answer}");
                assert_eq!(answer, error("invalid_request"));
            }
            assert_eq!(written(db.pool()).await, before);

            let (status, _, answer) = send_as(
                &state,
                KEY_SEC,
                Some(MATCHING[1]),
                Method::POST,
                &approve,
                &echo,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            assert_eq!(answer["result"], "applied");
            let (status, _, answer) = send_as(
                &state,
                KEY_TRUST,
                Some(MATCHING[2]),
                Method::POST,
                VERSIONS,
                &version,
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
            db.drop().await;
        }

        /// The admin router of `state` served by the serve loop
        /// (`admin_http::serve`) with `deadlines`, its stub acceptor
        /// naming the peers `peers`.
        async fn served(
            state: &AdminState,
            deadlines: crate::admin_http::serve::Deadlines,
            peers: &[(&str, AdminPeer)],
        ) -> crate::admin_http::serve::stub::Served {
            crate::admin_http::serve::stub::Served::spawn(
                admin_router(state.clone()),
                deadlines,
                crate::admin_http::serve::ServeLimits::default(),
                peers
                    .iter()
                    .map(|(name, peer)| ((*name).to_owned(), peer.clone()))
                    .collect(),
            )
            .await
        }

        /// Through the serve loop, over real sockets: two keep-alive
        /// connections with different peers, requests interleaved, each
        /// answer as their own connection's peer (the policy read 200 for
        /// an instance `security_admin`, 403 for a tenant `trust_admin`,
        /// whatever a header claims); a peer whose references do not hold
        /// its credential's `trust_anchor_ref` is 401 where its binding
        /// gives 200, and one whose references hold it 200.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn the_serve_loop_answers_each_connection_as_its_peer() {
            use crate::admin_http::serve::{Deadlines, stub::Client};

            let db = Db::create().await;
            seed_approval(db.pool()).await;
            let state = state_of(&db);
            let served = served(
                &state,
                Deadlines::of_state(&state),
                &[
                    ("sec", peer_of(KEY_SEC, None)),
                    ("trust", peer_of(KEY_TRUST, None)),
                    (
                        "mismatched",
                        peer_of(KEY_SEC, Some(&["deployment/other-ca"])),
                    ),
                    (
                        "anchored",
                        peer_of(KEY_SEC, Some(&["deployment/other-ca", ANCHOR])),
                    ),
                ],
            )
            .await;
            let policy = "/admin/v1/instance-security-policy";
            let mut sec = Client::connect(served.addr, "sec").await;
            let mut trust = Client::connect(served.addr, "trust").await;
            for _ in 0..3 {
                for (client, status, code, claimed) in [
                    (&mut sec, 200, None, KEY_TRUST),
                    (&mut trust, 403, Some("forbidden"), KEY_SEC),
                ] {
                    client
                        .send_with("GET", policy, &[&format!("X-Client-Cert: {claimed}")], "")
                        .await;
                    let answer = client.answer().await;
                    assert_eq!(answer.status, status, "{}", answer.body);
                    let body: serde_json::Value = serde_json::from_str(&answer.body).unwrap();
                    match code {
                        Some(code) => assert_eq!(body, error(code)),
                        None => assert_eq!(body["revision"], 1, "{body}"),
                    }
                    assert_eq!(answer.field("cache-control"), Some("no-store"));
                }
            }
            let mut mismatched = Client::connect(served.addr, "mismatched").await;
            let answer = mismatched.request("GET", policy, "").await;
            assert_eq!(
                (answer.status, answer.body.as_str()),
                (401, "{\"error\":\"unauthenticated\"}")
            );
            let mut anchored = Client::connect(served.addr, "anchored").await;
            assert_eq!(anchored.request("GET", policy, "").await.status, 200);
            served.shutdown().await.unwrap();
            db.drop().await;
        }

        /// A body that records whether it was asked for a byte.
        struct Watched {
            data: Option<&'static str>,
            polled: Arc<AtomicBool>,
        }

        impl HttpBody for Watched {
            type Data = Bytes;
            type Error = std::convert::Infallible;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
                self.polled.store(true, Ordering::Relaxed);
                Poll::Ready(
                    self.data
                        .take()
                        .map(|data| Ok(Frame::data(Bytes::from_static(data.as_bytes())))),
                )
            }
        }

        /// A write of a revoked credential, and one of a peer outside its
        /// credential's trust anchor references, is 401 without a byte of
        /// its body read; a usable credential's body is read. A store
        /// that fails the check is 503 with `Retry-After: 1`, again with
        /// no byte read, whatever the failure. A malformed path segment is
        /// 400 before the check, and the approve's read refuses a revoked
        /// credential with 401.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn no_body_byte_is_read_for_a_credential_that_authenticates_no_one() {
            let db = Db::create().await;
            seed_approval(db.pool()).await;
            sqlx::raw_sql(
                "UPDATE admin_credential SET status = 'disabled' WHERE id = 'crd_adm_trust'",
            )
            .execute(db.pool())
            .await
            .unwrap();
            let state = state_of(&db);
            let sent = |peer: AdminPeer, state: AdminState| async move {
                let polled = Arc::new(AtomicBool::new(false));
                let body = Watched {
                    data: Some(r#"{"name":"watched","expected_revision":0}"#),
                    polled: Arc::clone(&polled),
                };
                let mut request = Request::builder()
                    .method(Method::POST)
                    .uri(PROBES)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::new(body))
                    .unwrap();
                request.extensions_mut().insert(peer);
                let response = test_router(state).oneshot(request).await.unwrap();
                (response.status(), polled.load(Ordering::Relaxed))
            };
            for peer in [
                peer_of(KEY_TRUST, None),
                peer_of(KEY, Some(&["deployment/other-ca"])),
                peer_of("key_unknown", None),
            ] {
                assert_eq!(
                    sent(peer, state.clone()).await,
                    (StatusCode::UNAUTHORIZED, false)
                );
            }
            let failing = state_of(&db);
            let mut holder = db.pool().begin().await.unwrap();
            sqlx::raw_sql("LOCK TABLE admin_credential IN ACCESS EXCLUSIVE MODE")
                .execute(&mut *holder)
                .await
                .unwrap();
            let bound = Duration::from_millis(200);
            assert_eq!(
                sent(
                    peer_of(KEY, None),
                    failing.with_write_timeouts(bound, bound)
                )
                .await,
                (StatusCode::SERVICE_UNAVAILABLE, false)
            );
            holder.rollback().await.unwrap();
            assert_eq!(
                sent(peer_of(KEY, None), state.clone()).await,
                (StatusCode::CREATED, true)
            );
            // A malformed path segment is refused before the credential, so
            // a revoked and a usable one get the same 400.
            for peer in [peer_of(KEY_TRUST, None), peer_of(KEY, None)] {
                for segment in ["%00", "%FF"] {
                    let mut request = Request::builder()
                        .method(Method::PATCH)
                        .uri(format!("/admin/v1/tenants/{segment}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from("{}"))
                        .unwrap();
                    request.extensions_mut().insert(peer.clone());
                    let response = admin_router(state.clone()).oneshot(request).await.unwrap();
                    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{segment}");
                }
            }
            // The approve's read, reached by a credential revoked since
            // the extractor's check, is 401, not the approver's 403.
            let read = crate::admin_http::approvals::read_approval(
                &state,
                &peer_of(KEY_TRUST, None),
                crate::operation::ApprovalScope::Instance,
                "op_1",
            )
            .await;
            assert_eq!(read.err(), Some(AdminHttpError::UNAUTHENTICATED));
            // A store the check cannot reach at all is the retryable 503.
            db.pool().close().await;
            let mut request = Request::builder()
                .method(Method::POST)
                .uri(PROBES)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap();
            request.extensions_mut().insert(peer_of(KEY, None));
            let response = test_router(state.clone()).oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.headers()[header::RETRY_AFTER], "1");
            // So is the approve's read.
            let read = crate::admin_http::approvals::read_approval(
                &state,
                &peer_of(KEY, None),
                crate::operation::ApprovalScope::Instance,
                "op_1",
            )
            .await;
            assert_eq!(
                read.map(drop)
                    .map_err(|err| (err.code(), err.retry_after())),
                Err((ErrorCode::AuthUnavailable, Some(1)))
            );
            db.drop().await;
        }

        /// With one request in flight allowed, a revoked credential that
        /// announces a body and sends a part of it is answered at once, on
        /// connection after connection, and another operator's write is
        /// served meanwhile.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_revoked_credential_trickling_bodies_holds_no_slot() {
            use crate::admin_http::serve::{
                Deadlines, ServeLimits,
                stub::{Client, Served},
            };

            let db = Db::create().await;
            seed_approval(db.pool()).await;
            sqlx::raw_sql(
                "UPDATE admin_credential SET status = 'disabled' WHERE id = 'crd_adm_trust'",
            )
            .execute(db.pool())
            .await
            .unwrap();
            let state = state_of(&db);
            let served = Served::spawn(
                test_router(state.clone()),
                Deadlines::of_state(&state),
                ServeLimits::default().with_requests_in_flight(1).unwrap(),
                [
                    ("revoked".to_owned(), peer_of(KEY_TRUST, None)),
                    ("probe".to_owned(), peer_of(KEY, None)),
                ]
                .into(),
            )
            .await;
            let head = format!(
                "POST {PROBES} HTTP/1.1\r\nhost: localhost\r\n\
                 content-type: application/json\r\ncontent-length: 100\r\n\r\n{{"
            );
            let mut held = Vec::new();
            for name in 0..3 {
                let mut revoked = Client::connect(served.addr, "revoked").await;
                revoked.raw(head.as_bytes()).await;
                // The body read timeout (10 s) would answer a read one 400.
                let answer = tokio::time::timeout(Duration::from_secs(5), revoked.answer())
                    .await
                    .expect("answered without the rest of its body");
                assert_eq!(answer.status, 401, "{}", answer.body);
                // The rest of the body is not coming: the answer says it is
                // the connection's last.
                assert_eq!(answer.field("connection"), Some("close"));
                held.push(revoked);
                let mut probe = Client::connect(served.addr, "probe").await;
                let body = format!(r#"{{"name":"other-{name}","expected_revision":0}}"#);
                let answer = probe.request("POST", PROBES, &body).await;
                assert_eq!(answer.status, 201, "{}", answer.body);
            }
            served.shutdown().await.unwrap();
            db.drop().await;
        }

        /// `a_held_table_lock_bounds_every_read` through the serve loop,
        /// with the deadlines of the state (far past the bounds): while a
        /// session holds `admin_credential` in `ACCESS EXCLUSIVE` mode,
        /// every read route answers 503 `auth_unavailable` with
        /// `Retry-After: 1` by the read's own bound, within [200 ms, 2 s),
        /// on one keep-alive connection; once the lock is released, 403.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_held_table_lock_bounds_every_read_through_the_serve_loop() {
            use crate::admin_http::serve::{Deadlines, stub::Client};

            let db = Db::create().await;
            let bound = Duration::from_millis(200);
            let ceiling = Duration::from_secs(2);
            let long = Duration::from_secs(30);
            let paths = crate::admin_http::tests::read_paths();
            assert_eq!(paths.len(), 41, "a read route added: {paths:?}");
            let pool = untimed_pool(&db, 2).await;
            let mut holder = db.pool().begin().await.unwrap();
            sqlx::raw_sql("LOCK TABLE admin_credential IN ACCESS EXCLUSIVE MODE")
                .execute(&mut *holder)
                .await
                .unwrap();
            for (lock, statement) in [(bound, long), (long, bound)] {
                let state = AdminState::new(pool.clone(), Arc::new(Fixed))
                    .with_ids(Arc::new(SequentialIds::new()))
                    .with_write_timeouts(lock, statement);
                let deadlines = Deadlines::of_state(&state);
                let served = served(&state, deadlines, &[("probe", peer_of(KEY, None))]).await;
                let mut client = Client::connect(served.addr, "probe").await;
                for path in &paths {
                    let start = std::time::Instant::now();
                    let answer = client.request("GET", path, "").await;
                    let elapsed = start.elapsed();
                    assert_eq!(
                        (answer.status, answer.field("retry-after")),
                        (503, Some("1")),
                        "{path} {lock:?} {statement:?}"
                    );
                    assert_eq!(answer.body, "{\"error\":\"auth_unavailable\"}");
                    assert!(
                        elapsed >= bound && elapsed < ceiling,
                        "{path} {lock:?} {statement:?} {elapsed:?}"
                    );
                }
                served.shutdown().await.unwrap();
            }
            holder.rollback().await.unwrap();
            let state =
                AdminState::new(pool.clone(), Arc::new(Fixed)).with_write_timeouts(bound, bound);
            let served = served(
                &state,
                Deadlines::of_state(&state),
                &[("probe", peer_of(KEY, None))],
            )
            .await;
            let mut client = Client::connect(served.addr, "probe").await;
            for path in &paths {
                let answer = client.request("GET", path, "").await;
                assert_eq!(
                    (answer.status, answer.body.as_str()),
                    (403, "{\"error\":\"forbidden\"}"),
                    "{path}"
                );
            }
            served.shutdown().await.unwrap();
            pool.close().await;
            db.drop().await;
        }

        /// The deadline D through the serve loop, with a held table lock
        /// that the requests' bounds (30 s) do not cut: past its class's D
        /// (a test's, shorter than the bounds), the policy read answers 503
        /// `auth_unavailable` with `Retry-After: 1`; the policy toggle (a
        /// write), a keyset version create and an approve answer it without
        /// `Retry-After` (their outcome unknown); each at its own D, with
        /// `no-store`. Nothing is written; once the lock is released, the
        /// read answers 200.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn past_its_deadline_a_held_request_answers_by_its_class() {
            use crate::admin_http::serve::{Deadlines, stub::Client};

            let db = Db::create().await;
            seed_approval(db.pool()).await;
            let ms = Duration::from_millis;
            let long = Duration::from_secs(30);
            let pool = untimed_pool(&db, 4).await;
            let state = AdminState::new(pool.clone(), Arc::new(Fixed))
                .with_ids(Arc::new(SequentialIds::new()))
                .with_write_timeouts(long, long);
            let deadlines = Deadlines::fixed([ms(400), ms(600), ms(800), ms(1_000)]);
            let served = served(
                &state,
                deadlines,
                &[
                    ("sec", peer_of(KEY_SEC, None)),
                    ("trust", peer_of(KEY_TRUST, None)),
                ],
            )
            .await;
            let before = written(db.pool()).await;
            let mut holder = db.pool().begin().await.unwrap();
            sqlx::raw_sql("LOCK TABLE admin_credential IN ACCESS EXCLUSIVE MODE")
                .execute(&mut *holder)
                .await
                .unwrap();
            let version = version_body();
            let echo = format!(
                r#"{{"request_digest":"{}","expected_revision":1}}"#,
                "A".repeat(43)
            );
            for (name, method, path, body, deadline, retry) in [
                (
                    "sec",
                    "GET",
                    "/admin/v1/instance-security-policy",
                    "",
                    ms(400),
                    Some("1"),
                ),
                (
                    "sec",
                    "PATCH",
                    "/admin/v1/instance-security-policy",
                    r#"{"widening_second_approver":true,"expected_revision":1}"#,
                    ms(600),
                    None,
                ),
                ("trust", "POST", VERSIONS, version.as_str(), ms(800), None),
                (
                    "sec",
                    "POST",
                    "/admin/v1/tenants/ten_a/operations/op_1/approve",
                    echo.as_str(),
                    ms(1_000),
                    None,
                ),
            ] {
                let mut client = Client::connect(served.addr, name).await;
                let start = std::time::Instant::now();
                let answer = client.request(method, path, body).await;
                let elapsed = start.elapsed();
                assert_eq!(answer.status, 503, "{method} {path} {}", answer.body);
                assert_eq!(answer.body, "{\"error\":\"auth_unavailable\"}");
                assert_eq!(answer.field("retry-after"), retry, "{method} {path}");
                assert_eq!(answer.field("cache-control"), Some("no-store"));
                assert!(
                    elapsed >= deadline && elapsed < deadline + ms(1_500),
                    "{method} {path} {elapsed:?}"
                );
            }
            holder.rollback().await.unwrap();
            assert_eq!(written(db.pool()).await, before);
            let mut client = Client::connect(served.addr, "sec").await;
            let answer = client
                .request("GET", "/admin/v1/instance-security-policy", "")
                .await;
            assert_eq!(answer.status, 200, "{}", answer.body);
            served.shutdown().await.unwrap();
            pool.close().await;
            db.drop().await;
        }
    }
}
