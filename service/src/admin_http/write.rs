//! The request layer of the admin writes (see the module docs of
//! [`crate::admin_http`], "Writes"): the body extractor [`AdminWrite`], the
//! transaction helper [`run_write`] and the response envelope [`Written`].
//! No route uses them yet; the first write route (S4-1) is their first
//! production caller.

// Until a write route calls them, everything but the public constants is
// used by this module's unit tests only.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the first write route (S4-1) is the caller")
)]

use std::{collections::BTreeSet, fmt, pin::Pin, time::SystemTime};

use axum::{
    Json,
    body::{Body, to_bytes},
    extract::{FromRequest, FromRequestParts, Request},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{
    Deserializer, Serialize,
    de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use sqlx::{Postgres, Transaction};

use super::{AdminHttpError, AdminPeer, AdminState, from_registry};
use crate::ids::{IdError, IdGenerator, IdKind};
use crate::jwk::Algorithm;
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

/// A write request's verified peer and its body, `T`, or the request's
/// refusal: 401 `unauthenticated` without a peer, before a byte of the body
/// is read, then 400 `invalid_request` for a body that
///
/// - exceeds `LIMIT` bytes ([`WRITE_BODY_LIMIT`] by default), counted on
///   the raw bytes as they arrive, before any parse (not 413, so the code
///   keeps its one status);
/// - is not `application/json` (the `Content-Type` is checked by `axum`'s
///   [`Json`] extractor; no code of this module reads a header) or not one
///   JSON value;
/// - holds a NUL character in any string, a member name included, or names
///   a member twice in one object, at any depth;
/// - does not deserialize as `T`: a missing or unknown member, or a value
///   of the wrong type.
///
/// Unknown members are refused by `T` itself: every body type derives
/// `Deserialize` with `#[serde(deny_unknown_fields)]`, at every level. A
/// read-only member is unknown to the body type that leaves it out.
///
/// As a [`FromRequest`] extractor it is a handler's last argument; it
/// extracts the [`AdminPeer`] itself, so a write handler takes no separate
/// peer argument and cannot read the body before the peer.
#[derive(Debug)]
pub(super) struct AdminWrite<T, const LIMIT: usize = WRITE_BODY_LIMIT> {
    pub(super) peer: AdminPeer,
    pub(super) body: T,
}

impl<S, T, const LIMIT: usize> FromRequest<S> for AdminWrite<T, LIMIT>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = AdminHttpError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (mut parts, body) = request.into_parts();
        let peer = AdminPeer::from_request_parts(&mut parts, state).await?;
        // Stops reading once the bound is passed: an oversize body is never
        // buffered whole, and never parsed.
        let Ok(bytes) = to_bytes(body, LIMIT).await else {
            return Err(AdminHttpError::INVALID_REQUEST);
        };
        let request = Request::from_parts(parts, Body::from(bytes.clone()));
        let Ok(Json(body)) = Json::<T>::from_request(request, state).await else {
            return Err(AdminHttpError::INVALID_REQUEST);
        };
        if !is_strict_json(&bytes) {
            return Err(AdminHttpError::INVALID_REQUEST);
        }
        Ok(Self { peer, body })
    }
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
/// own), the allowed algorithm set and the time of the request.
pub(super) struct WriteCall<'a, const N: usize> {
    /// The canonical public identity of the verified peer, which names a
    /// usable credential (checked in this transaction).
    pub(super) public_identity: &'a str,
    /// One new ID per [`IdKind`] the handler asked for, in its order.
    pub(super) ids: [String; N],
    pub(super) generator: &'a dyn IdGenerator,
    pub(super) allowed: &'static [Algorithm],
    /// The state's clock, read once after the IDs.
    pub(super) now: SystemTime,
}

/// The future of a [`run_write`] call, boxed: an `async` closure that
/// borrows the transaction would make the handler's future `Send` for one
/// lifetime only, which `axum` refuses. A call is
/// `|transaction, call| Box::pin(async move { ... })`.
pub(super) type CallFuture<'t, R> = Pin<Box<dyn Future<Output = R> + Send + 't>>;

/// Runs one write: the transaction of every admin write handler, after its
/// request was parsed (by [`AdminWrite`] and the handler's path and query,
/// from the request's bytes alone).
///
/// 1. `BEGIN ISOLATION LEVEL READ COMMITTED` on the state's pool.
/// 2. [`authenticate_operator`] in that transaction: a peer that names no
///    usable credential is 401 `unauthenticated`, the same bytes as no
///    peer. The library write's own `Unauthorized` is then a 403 only.
/// 3. One new ID of each of `kinds` from the state's generator: a failure is
///    500 `server_error` (D1: nothing written).
/// 4. `call`, with the transaction and a [`WriteCall`].
/// 5. `COMMIT` when the call returned `Ok`, `ROLLBACK` when any step
///    failed. The error maps through its family's function (the
///    `From<&E> for AdminHttpError` of `error`); a 5xx is logged with the
///    error's `Debug`, which holds no value of the request.
///
/// A failed `COMMIT` is 503 `auth_unavailable` without `Retry-After`: the
/// outcome is unknown, so the client reads before it writes again. A
/// `40001` or `40P01`, from any step or from the `COMMIT`, is 503 with
/// `Retry-After: 1` (the transaction rolled back, so a retry of the whole
/// request may succeed); the server never retries it itself.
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
    let mut transaction = match state.pool.begin_with(BEGIN).await {
        Ok(transaction) => transaction,
        Err(err) => return Err(failed::<RegistryError>(&err.into())),
    };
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
    let generator = state.ids.as_ref();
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
    };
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

/// The response of a write's error, logged first when it is a server-side
/// one (the error's `Debug`, which holds no value of the request).
fn failed<E>(err: &E) -> AdminHttpError
where
    E: fmt::Debug,
    for<'e> AdminHttpError: From<&'e E>,
{
    let mapped = AdminHttpError::from(err);
    if mapped.status().is_server_error() {
        tracing::warn!(error = ?err, "admin write failed");
    }
    mapped
}

/// A failed `COMMIT` after the call succeeded: 503 with `Retry-After` for
/// a `40001` or `40P01` (nothing committed), else 503 without it (the
/// outcome is unknown).
fn commit_failed(err: sqlx::Error) -> AdminHttpError {
    let err = RegistryError::from(err);
    tracing::warn!(error = ?err, "admin write commit failed");
    match err {
        RegistryError::Retry(_) => from_registry(&err),
        RegistryError::NotFound
        | RegistryError::StaleRevision
        | RegistryError::AlreadyExists { .. }
        | RegistryError::Invariant { .. }
        | RegistryError::Guard
        | RegistryError::UnreadableTimestamp { .. }
        | RegistryError::Other(_)
        | RegistryError::ReservedActorId
        | RegistryError::RequiredPredicate { .. } => AdminHttpError::AUTH_UNAVAILABLE,
    }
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

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, sync::Arc, time::Duration};

    use axum::{
        Extension, Router,
        body::to_bytes,
        extract::{Path, State, rejection::PathRejection},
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
    use crate::admin_http::{ADMIN_WRITE_ROUTES, admin_router, finish, routes};
    use crate::operation::SystemClock;

    /// The DER `SubjectPublicKeyInfo` of an Ed25519 key (as in `peer.rs`).
    const ED25519_SPKI: [u8; 44] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x51, 0xf4, 0x58,
        0x9a, 0x4c, 0xc7, 0x8f, 0xa1, 0xb0, 0xb8, 0xb6, 0x2c, 0x23, 0xeb, 0x53, 0x90, 0x68, 0x97,
        0x4c, 0x29, 0xee, 0x0c, 0x6a, 0x22, 0x94, 0x40, 0x51, 0x8d, 0x91, 0x63, 0xf0, 0xe4,
    ];

    fn peer() -> AdminPeer {
        AdminPeer::from_peer_spki(&ED25519_SPKI).unwrap()
    }

    /// The test write routes: a create, an update with a path parameter, and
    /// an upload with the keyset upload's bound. Test-only: the production
    /// router has no write route yet.
    const PROBES: &str = "/admin/v1/test-probes";
    const PROBE: &str = "/admin/v1/test-probes/{probe}";
    const UPLOADS: &str = "/admin/v1/test-uploads";
    const TEST_WRITE_ROUTES: [(Method, &str); 3] = [
        (Method::POST, PROBES),
        (Method::PATCH, PROBE),
        (Method::POST, UPLOADS),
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

    /// The upload's body: any JSON value, as a raw JWKS.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct UploadBody {
        public_jwks: serde_json::Value,
    }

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
    /// that raises that SQLSTATE at `COMMIT`, and `isolation` reads the
    /// transaction's isolation level.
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
        match body.name.as_str() {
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
            allowed: call.allowed.len(),
            revision: 1,
        })
    }

    async fn create_probe(
        State(state): State<AdminState>,
        write: AdminWrite<ProbeBody>,
    ) -> Result<Written<ProbeObject, PendingProbe>, AdminHttpError> {
        let AdminWrite { peer, body } = write;
        let object = run_write(&state, &peer, [IdKind::TrustSource], |transaction, call| {
            Box::pin(probe(transaction, call, body))
        })
        .await?;
        Ok(Written::Created(object))
    }

    /// Applied with `acknowledge_widening`, else pending.
    async fn update_probe(
        State(state): State<AdminState>,
        path: Result<Path<String>, PathRejection>,
        write: AdminWrite<ProbeBody>,
    ) -> Result<Written<ProbeObject, PendingProbe>, AdminHttpError> {
        let AdminWrite { peer, body } = write;
        let Ok(Path(id)) = path else {
            return Err(AdminHttpError::INVALID_REQUEST);
        };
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
        let AdminWrite { peer, body } = write;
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
            .route(PROBE, patch(update_probe))
            .route(UPLOADS, post(upload));
        finish(routes().merge(writes), state)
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

    async fn extract<T: DeserializeOwned + Send, const LIMIT: usize>(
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
        ] {
            let request = request(&Method::POST, "/", content_type, valid, Some(peer()));
            assert_eq!(
                probe_body(request).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{content_type:?}"
            );
        }
        let request = request(
            &Method::POST,
            "/",
            Some("application/json; charset=utf-8"),
            valid,
            Some(peer()),
        );
        assert!(probe_body(request).await.is_ok());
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

    async fn status_and_body(router: Router, request: Request) -> (StatusCode, String) {
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let status = response.status();
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    /// Without a store: every write route and method is 401 without a
    /// peer, whatever the body; with one, the route's method is 400 for a
    /// malformed body and the others are 404, all before the store is
    /// reached; an unknown path beside a route is 404.
    async fn check_write_routes(router: impl Fn() -> Router, table: &[(Method, &str)]) {
        for (route_method, route) in table {
            let path = filled(route);
            for method in &METHODS {
                for (content_type, body) in malformed_bodies() {
                    let (status, text) = status_and_body(
                        router(),
                        request(method, &path, content_type, body.clone(), None),
                    )
                    .await;
                    assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
                    if method != Method::HEAD {
                        assert_eq!(text, r#"{"error":"unauthenticated"}"#);
                    }
                    let (status, text) = status_and_body(
                        router(),
                        request(method, &path, content_type, body, Some(peer())),
                    )
                    .await;
                    if method == route_method {
                        assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {path}");
                        assert_eq!(text, r#"{"error":"invalid_request"}"#);
                    } else {
                        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
                    }
                }
            }
            for unknown in [format!("{path}/x"), format!("{path}/"), path.to_uppercase()] {
                let (status, _) = status_and_body(
                    router(),
                    request(
                        route_method,
                        &unknown,
                        Some("application/json"),
                        "{}",
                        Some(peer()),
                    ),
                )
                .await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{route_method} {unknown}");
            }
        }
    }

    #[tokio::test]
    async fn every_write_route_refuses_before_the_store() {
        check_write_routes(|| admin_router(state()), &ADMIN_WRITE_ROUTES).await;
        check_write_routes(|| test_router(state()), &TEST_WRITE_ROUTES).await;
        // A well-formed body passes the request layer and reaches the store,
        // which this pool never connects to: 503, the outage.
        let probe = r#"{"name":"a","expected_revision":1}"#;
        for (method, path, body) in [
            (Method::POST, PROBES, probe.to_owned()),
            (
                Method::PATCH,
                "/admin/v1/test-probes/tsrc_1",
                probe.to_owned(),
            ),
            (
                Method::POST,
                UPLOADS,
                upload_of_size(KEYSET_UPLOAD_BODY_LIMIT),
            ),
        ] {
            let (status, text) = status_and_body(
                test_router(state()),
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

    /// The helper against a real PostgreSQL server: the transaction's
    /// level, the credential check, the ID failure, commit and rollback,
    /// and the 503s of a serialization failure and of a failed `COMMIT`.
    /// Needs `SKYOAUTH_IT_DATABASE_URL`, as the `service/tests` database
    /// tests (see `service/tests/common/mod.rs`).
    mod database {
        use std::str::FromStr;

        use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool};

        use super::*;
        use crate::admin_http::test_support::with_admin_peer;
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
            /// pool whose sessions default to `REPEATABLE READ`.
            async fn create() -> Self {
                let admin_url = std::env::var("SKYOAUTH_IT_DATABASE_URL")
                    .ok()
                    .filter(|url| !url.is_empty())
                    .expect("SKYOAUTH_IT_DATABASE_URL must be set to run this database test");
                let nanos = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap()
                    .subsec_nanos();
                let name = format!("skyoauth_test_{}_write_{nanos}", std::process::id());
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
                    .database(&db.name);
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
                 INSERT INTO admin_credential (id, admin_id, public_identity, trust_anchor_ref, status) \
                   VALUES ('crd_adm_probe', 'adm_probe', 'key_adm_probe', 'deployment/operator-ca', 'enabled');",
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

        /// The response of `body` sent by `identity` to `method path`.
        async fn send(
            state: &AdminState,
            identity: &str,
            method: Method,
            path: &str,
            body: &str,
        ) -> (StatusCode, Option<String>, serde_json::Value) {
            let request = with_admin_peer(
                request(
                    &method,
                    path,
                    Some("application/json"),
                    body.to_owned(),
                    None,
                ),
                identity,
            );
            let response = test_router(state.clone()).oneshot(request).await.unwrap();
            let status = response.status();
            let retry_after = response
                .headers()
                .get(header::RETRY_AFTER)
                .map(|value| value.to_str().unwrap().to_owned());
            let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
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
                    "acknowledge_widening": false, "isolation": null,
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

        /// A `40001` in the call, and one at `COMMIT`, is 503 with
        /// `Retry-After: 1`, and nothing is written; another failure of the
        /// `COMMIT` is 503 without it.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn a_serialization_failure_is_a_retryable_503() {
            let db = Db::create().await;
            let state = state_of(&db);
            for (name, retry) in [
                ("serialize", Some("1")),
                ("commit-40001", Some("1")),
                ("commit-40P01", Some("1")),
                ("commit-P0001", None),
                ("commit-23505", None),
            ] {
                let (status, retry_after, body) = create(&state, KEY, name).await;
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{name}");
                assert_eq!(retry_after.as_deref(), retry, "{name}");
                assert_eq!(body, error("auth_unavailable"));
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
    }
}
