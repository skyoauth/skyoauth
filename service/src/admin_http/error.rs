//! The admin error-to-HTTP mapping: one pure function per error family,
//! each an exhaustive `match` that names every variant of the crate's
//! error enums, the ones inside an [`ApprovalError`] included (a new
//! variant fails the build), and the one response shape. The whole table is in the module docs of
//! [`crate::admin_http`], "Errors".

use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::admin::AdminWriteError;
use crate::identity::IdentityError;
use crate::ids::IdError;
use crate::operation::{ApprovalError, NotApprovableReason, OperationReadError};
use crate::persistence::registry::{InvariantKind, RegistryError};
use crate::trust::{AlgorithmNameReason, KeysetWriteError, SourceWriteError};

/// The `Retry-After` of a retryable 503, in seconds (inferred: one
/// second, well inside the 300 s bound of ERR-047).
pub const RETRY_AFTER_SECONDS: u32 = 1;

/// SQLSTATE class 08, `connection_exception`.
const CONNECTION_EXCEPTION_CLASS: &str = "08";
/// SQLSTATE class 53, `insufficient_resources`.
const INSUFFICIENT_RESOURCES_CLASS: &str = "53";
/// The SQLSTATEs of class 57, `operator_intervention`, that start with
/// `57P0`, matched as a prefix (any `57P0x`): the defined ones are `57P01`
/// to `57P05`, `admin_shutdown`, `crash_shutdown`, `cannot_connect_now`,
/// `database_dropped` and `idle_session_timeout`. Not `57014`
/// ([`QUERY_CANCELED`]).
const SHUTDOWN_PREFIX: &str = "57P0";
/// `lock_not_available`: a `NOWAIT` lock or a `lock_timeout`.
const LOCK_NOT_AVAILABLE: &str = "55P03";
/// `query_canceled`: a `statement_timeout`, or a cancel request.
const QUERY_CANCELED: &str = "57014";

/// The value of the body's one member, `error`. Each code has one status
/// ([`Self::status`]). `unauthenticated`, `forbidden` and `auth_unavailable`
/// are the frozen reasons of errors-retry ERR-070, `invalid_request` and
/// `server_error` the OAuth `error` values (RFC 6749); the others are
/// proposed by this module (see the module docs of [`crate::admin_http`],
/// "Wire codes").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ErrorCode {
    /// 401: no verified peer identity on the request.
    Unauthenticated,
    /// 403: the peer's credential does not authorize the request.
    Forbidden,
    /// 404: no such object the caller may see on this path.
    NotFound,
    /// 400: the request or one of its values is malformed.
    InvalidRequest,
    /// 409: the target moved: read it again.
    StaleRevision,
    /// 409: the request conflicts with the stored state.
    Conflict,
    /// 409: the operation is consumed, revoked, expired or not of the flow.
    NotApprovable,
    /// 409: the write's tenant is disabled.
    TenantDisabled,
    /// 422: a widening write without `acknowledge_widening`.
    WideningNotAcknowledged,
    /// 500: a server or data-integrity error; nothing was written.
    ServerError,
    /// 503: the store or another dependency is unavailable.
    AuthUnavailable,
}

impl ErrorCode {
    /// Every code.
    pub const ALL: [Self; 11] = [
        Self::Unauthenticated,
        Self::Forbidden,
        Self::NotFound,
        Self::InvalidRequest,
        Self::StaleRevision,
        Self::Conflict,
        Self::NotApprovable,
        Self::TenantDisabled,
        Self::WideningNotAcknowledged,
        Self::ServerError,
        Self::AuthUnavailable,
    ];

    /// The wire value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::InvalidRequest => "invalid_request",
            Self::StaleRevision => "stale_revision",
            Self::Conflict => "conflict",
            Self::NotApprovable => "not_approvable",
            Self::TenantDisabled => "tenant_disabled",
            Self::WideningNotAcknowledged => "widening_not_acknowledged",
            Self::ServerError => "server_error",
            Self::AuthUnavailable => "auth_unavailable",
        }
    }

    /// The code's status.
    pub const fn status(self) -> StatusCode {
        match self {
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::InvalidRequest => StatusCode::BAD_REQUEST,
            Self::StaleRevision | Self::Conflict | Self::NotApprovable | Self::TenantDisabled => {
                StatusCode::CONFLICT
            }
            Self::WideningNotAcknowledged => StatusCode::UNPROCESSABLE_ENTITY,
            Self::ServerError => StatusCode::INTERNAL_SERVER_ERROR,
            Self::AuthUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// An admin error response: the code, and whether it carries
/// `Retry-After: 1` ([`RETRY_AFTER_SECONDS`]). The body is
/// `{"error":"<code>"}` and nothing else: no description, no value of the
/// request or of a row, no key byte, no version member (ERR-072).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminHttpError {
    code: ErrorCode,
    retry: bool,
}

impl AdminHttpError {
    /// No verified peer identity (see [`super::AdminPeer`]).
    pub const UNAUTHENTICATED: Self = Self::of(ErrorCode::Unauthenticated);
    /// A usable credential without the role and scope the request needs.
    pub const FORBIDDEN: Self = Self::of(ErrorCode::Forbidden);
    /// The one `NotFound` of every admin path.
    pub const NOT_FOUND: Self = Self::of(ErrorCode::NotFound);
    /// A malformed request.
    pub const INVALID_REQUEST: Self = Self::of(ErrorCode::InvalidRequest);
    /// 503 `auth_unavailable` without `Retry-After`, the response of an
    /// unavailable store. The write layer answers it itself for a write
    /// whose `COMMIT` failed with no SQLSTATE, whose outcome is unknown; a
    /// `COMMIT` that failed with a SQLSTATE maps through [`from_registry`]
    /// instead, which gives this same value for class 08 and `57P0x` (see
    /// the module docs of [`crate::admin_http`], "Writes").
    pub const AUTH_UNAVAILABLE: Self = Self::of(ErrorCode::AuthUnavailable);

    const fn of(code: ErrorCode) -> Self {
        Self { code, retry: false }
    }

    /// A retryable 503 with `Retry-After`. Also the serve loop's answer,
    /// of `auth_unavailable`, to a request that finds the in-flight request
    /// cap full and to a read past its deadline (`admin_http::serve`; a
    /// write past its deadline gets [`Self::AUTH_UNAVAILABLE`]).
    pub(super) const fn retry(code: ErrorCode) -> Self {
        Self { code, retry: true }
    }

    /// An `auth_unavailable` as its retryable form, any other error as it
    /// is: for a step after which nothing was written.
    pub(super) fn retryable_if_unavailable(self) -> Self {
        match self.code {
            ErrorCode::AuthUnavailable => Self::retry(self.code),
            _ => self,
        }
    }

    pub const fn code(self) -> ErrorCode {
        self.code
    }

    pub const fn status(self) -> StatusCode {
        self.code.status()
    }

    /// The `Retry-After` seconds, if any.
    pub const fn retry_after(self) -> Option<u32> {
        if self.retry {
            Some(RETRY_AFTER_SECONDS)
        } else {
            None
        }
    }

    /// The body's bytes: `{"error":"<code>"}`.
    pub fn body(self) -> String {
        format!("{{\"error\":\"{}\"}}", self.code.as_str())
    }
}

impl IntoResponse for AdminHttpError {
    fn into_response(self) -> Response {
        let mut response = (self.status(), self.body()).into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if let Some(seconds) = self.retry_after() {
            headers.insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}

const fn code(code: ErrorCode) -> AdminHttpError {
    AdminHttpError::of(code)
}

/// [`IdError`]: every variant is a server error (D1: an RNG failure
/// answers 5xx and the write writes nothing).
pub const fn from_id(err: &IdError) -> AdminHttpError {
    match err {
        IdError::SourceFailed | IdError::Exhausted => code(ErrorCode::ServerError),
    }
}

/// [`IdentityError`]: the submitted key bytes are not one DER
/// `SubjectPublicKeyInfo`, or not a valid Ed25519 or P-256 key in its
/// accepted form, a
/// malformed value.
pub const fn from_identity(err: &IdentityError) -> AdminHttpError {
    match err {
        IdentityError::Empty
        | IdentityError::TooLarge
        | IdentityError::Truncated
        | IdentityError::NotDer
        | IdentityError::TrailingBytes
        | IdentityError::NotSpki
        | IdentityError::UnsupportedKey => code(ErrorCode::InvalidRequest),
    }
}

/// [`InvariantKind`] of a [`RegistryError::Invariant`].
const fn from_invariant(kind: InvariantKind) -> AdminHttpError {
    match kind {
        // A value the schema's checks refuse: a length, a character set, a
        // list domain, a missing required value.
        InvariantKind::Check | InvariantKind::NotNull => code(ErrorCode::InvalidRequest),
        // A referenced row is missing or not enabled: the stored state.
        InvariantKind::ForeignKey
        | InvariantKind::AssignmentActive
        | InvariantKind::EgressEntryEnabled => code(ErrorCode::Conflict),
        // Tripwires behind checks the service makes first: reaching one is
        // a server error.
        InvariantKind::SameTenantOperation | InvariantKind::DistinctApprover => {
            code(ErrorCode::ServerError)
        }
    }
}

/// The [`sqlx::Error`] of a [`RegistryError::Other`], which the registry
/// leaves unclassified: an unavailable store is 503, a lock or statement
/// timeout 503 with `Retry-After` (as a [`RegistryError::Retry`]: the
/// whole request may succeed again), and everything else 500.
///
/// - 503: a connection or TLS failure ([`sqlx::Error::Io`],
///   [`sqlx::Error::Tls`]), no pooled connection in time or a closed pool
///   ([`sqlx::Error::PoolTimedOut`], [`sqlx::Error::PoolClosed`]), and the
///   SQLSTATE classes 08 (`connection_exception`) and 53
///   (`insufficient_resources`) and every code with the prefix `57P0` (a
///   prefix match; PostgreSQL defines `57P01` to `57P05`: a server
///   shutting down, starting up or dropping the database, an idle session
///   timed out).
/// - 503 with `Retry-After`: `55P03` (`lock_not_available`) and `57014`
///   (`query_canceled`). The registry keeps them in `Other` (only `40001`
///   and `40P01` are its `Retry`); the HTTP layer retries them as it
///   retries those.
/// - 500: a decode or encode failure, a protocol error, an unknown
///   SQLSTATE, and a constraint violation whose name is not in
///   [`KNOWN_CONSTRAINTS`](crate::persistence::registry::KNOWN_CONSTRAINTS):
///   a server or data-integrity error (inferred).
fn from_store_failure(err: &sqlx::Error) -> AdminHttpError {
    match err {
        sqlx::Error::Io(_)
        | sqlx::Error::Tls(_)
        | sqlx::Error::PoolTimedOut
        | sqlx::Error::PoolClosed => code(ErrorCode::AuthUnavailable),
        sqlx::Error::Database(db) => match db.code().as_deref() {
            Some(LOCK_NOT_AVAILABLE | QUERY_CANCELED) => {
                AdminHttpError::retry(ErrorCode::AuthUnavailable)
            }
            Some(sqlstate)
                if sqlstate.starts_with(CONNECTION_EXCEPTION_CLASS)
                    || sqlstate.starts_with(INSUFFICIENT_RESOURCES_CLASS)
                    || sqlstate.starts_with(SHUTDOWN_PREFIX) =>
            {
                code(ErrorCode::AuthUnavailable)
            }
            _ => code(ErrorCode::ServerError),
        },
        _ => code(ErrorCode::ServerError),
    }
}

/// [`RegistryError`].
pub fn from_registry(err: &RegistryError) -> AdminHttpError {
    match err {
        RegistryError::NotFound => AdminHttpError::NOT_FOUND,
        RegistryError::StaleRevision => code(ErrorCode::StaleRevision),
        RegistryError::AlreadyExists { .. } | RegistryError::Guard => code(ErrorCode::Conflict),
        RegistryError::Invariant { kind, .. } => from_invariant(*kind),
        RegistryError::UnreadableTimestamp { .. } => code(ErrorCode::ServerError),
        RegistryError::Retry(_) => AdminHttpError::retry(ErrorCode::AuthUnavailable),
        RegistryError::Other(err) => from_store_failure(err),
        RegistryError::ReservedActorId
        | RegistryError::RequiredPredicate { .. }
        | RegistryError::TemplateMisfit => code(ErrorCode::InvalidRequest),
    }
}

/// [`AdminWriteError`].
pub fn from_admin_write(err: &AdminWriteError) -> AdminHttpError {
    match err {
        AdminWriteError::Unauthorized | AdminWriteError::PrincipalKindNotAllowed => {
            code(ErrorCode::Forbidden)
        }
        AdminWriteError::UnsupportedIsolation => code(ErrorCode::ServerError),
        AdminWriteError::TenantDisabled => code(ErrorCode::TenantDisabled),
        // A key the signature algorithm policy refuses: `invalid_request`,
        // as every key refusal (`docs/proposals/signature-algorithm-policy.md`,
        // section 5, "One code for a refused algorithm").
        AdminWriteError::InvalidDestination
        | AdminWriteError::InvalidTrustAnchorRef
        | AdminWriteError::AlgorithmRefused => code(ErrorCode::InvalidRequest),
        // The write would leave no active instance security_admin: a
        // refusal by the stored state, which another write must change first.
        AdminWriteError::LastSecurityAdmin => code(ErrorCode::Conflict),
        // An enable's stored destination: a refusal by the stored state.
        AdminWriteError::InvalidStoredDestination => code(ErrorCode::Conflict),
        AdminWriteError::WideningNotAcknowledged => code(ErrorCode::WideningNotAcknowledged),
        // The issuer keys (`crate::admin::issuer_key`): a reference or a
        // validity of the request is a refusal of its value; a missing
        // audit sink and a key in the wrong state refusals by the stored
        // state (and the time).
        AdminWriteError::InvalidKeyReference | AdminWriteError::InvalidKeyValidity => {
            code(ErrorCode::InvalidRequest)
        }
        AdminWriteError::AuditSinkRequired
        | AdminWriteError::IssuerKeyNotPromotable
        | AdminWriteError::IssuerKeyNotRetirable => code(ErrorCode::Conflict),
        // The gate is on and the write has no operation kind to go pending
        // in (a conflict with the instance policy). No write returns it since
        // every gated write has its kind (the grant list additions last,
        // S3c-3a).
        AdminWriteError::SecondApproverRequired => code(ErrorCode::Conflict),
        // The list-set bound (`docs/proposals/workload-admin-routes.md`,
        // "Conventions every new route keeps"): a create's input over it is
        // a refusal of the request's value; an addition to a full set a
        // refusal by the stored state, which a removal must change first.
        AdminWriteError::ListSetTooLarge => code(ErrorCode::InvalidRequest),
        AdminWriteError::ListSetFull => code(ErrorCode::Conflict),
        // The constraint schemas (`crate::admin`, "Constraint schemas"): a
        // `constraint_versions` not in its form is a refusal of the
        // request's value; an action dimension the server's schema does not
        // define, and a schema that drops one an enabled action requires,
        // are refusals by the stored state, which another write (of the
        // schema, or of the action) must change first.
        AdminWriteError::InvalidConstraintSchema => code(ErrorCode::InvalidRequest),
        AdminWriteError::UnknownResourceDimension | AdminWriteError::RequiredDimensionInUse => {
            code(ErrorCode::Conflict)
        }
        // A missing row is effectively unreachable after the
        // authorization: bootstrap writes the policy row in the transaction
        // that enrolls the first operator, so no request before it is
        // authorized. A row whose signature algorithm policy is not
        // canonical is the same refusal on a write that needs it (see the
        // module docs). Mapped as a store failure that a retry may clear
        // (D18: it never widens).
        AdminWriteError::PolicyUnavailable => AdminHttpError::retry(ErrorCode::AuthUnavailable),
        AdminWriteError::PublicKey(err) => from_identity(err),
        AdminWriteError::Id(err) => from_id(err),
        AdminWriteError::Registry(err) => from_registry(err),
    }
}

/// [`KeysetWriteError`], also inside [`ApprovalError::Keyset`].
pub fn from_keyset_write(err: &KeysetWriteError) -> AdminHttpError {
    match err {
        KeysetWriteError::Unauthorized => code(ErrorCode::Forbidden),
        KeysetWriteError::Upload(_) | KeysetWriteError::PrivateMemberInProvenance => {
            code(ErrorCode::InvalidRequest)
        }
        KeysetWriteError::Overlap(_) | KeysetWriteError::TooManyEnabledVersions => {
            code(ErrorCode::Conflict)
        }
        KeysetWriteError::StoredVersion { .. }
        | KeysetWriteError::StoredFingerprintMismatch
        | KeysetWriteError::UnsupportedIsolation => code(ErrorCode::ServerError),
        KeysetWriteError::WorkerUnavailable => code(ErrorCode::AuthUnavailable),
        // `PolicyUnavailable`: see [`from_admin_write`].
        KeysetWriteError::ValidationBusy | KeysetWriteError::PolicyUnavailable => {
            AdminHttpError::retry(ErrorCode::AuthUnavailable)
        }
        KeysetWriteError::WideningNotAcknowledged => code(ErrorCode::WideningNotAcknowledged),
        KeysetWriteError::TenantDisabled => code(ErrorCode::TenantDisabled),
        KeysetWriteError::Registry(err) => from_registry(err),
    }
}

/// [`SourceWriteError`], also inside [`ApprovalError::Source`].
pub fn from_source_write(err: &SourceWriteError) -> AdminHttpError {
    match err {
        SourceWriteError::Unauthorized => code(ErrorCode::Forbidden),
        SourceWriteError::InvalidDestination { .. }
        | SourceWriteError::AlgorithmName {
            reason: AlgorithmNameReason::Unknown | AlgorithmNameReason::Refused,
            ..
        } => code(ErrorCode::InvalidRequest),
        SourceWriteError::EgressNotAllowed { .. } => code(ErrorCode::Conflict),
        SourceWriteError::UnsupportedIsolation => code(ErrorCode::ServerError),
        SourceWriteError::WideningNotAcknowledged => code(ErrorCode::WideningNotAcknowledged),
        // See [`from_admin_write`].
        SourceWriteError::PolicyUnavailable => AdminHttpError::retry(ErrorCode::AuthUnavailable),
        SourceWriteError::TenantDisabled => code(ErrorCode::TenantDisabled),
        // A source update that would leave a stored binding misfit: a
        // refusal by the stored bindings, which another write must change
        // first. A binding write's misfit is a refusal of its value.
        SourceWriteError::Registry(RegistryError::TemplateMisfit) => code(ErrorCode::Conflict),
        SourceWriteError::Registry(err) => from_registry(err),
    }
}

/// A [`RegistryError`] of the approval family, also inside
/// [`ApprovalError::Keyset`] and [`ApprovalError::Source`]: the values an
/// approve writes are the stored plan's (D7: the database constraints run
/// at approve only), and a cancel, reject or toggle submits no value a
/// constraint checks, so a check or not-null refusal is one by the stored
/// state, 409 `not_approvable`; every other error maps as
/// [`from_registry`] (an approved write's `StaleRevision` and
/// `AlreadyExists` are mapped before this, in [`from_approval`]). Every
/// variant is named, so a new one fails the build here too.
fn from_applied_registry(err: &RegistryError) -> AdminHttpError {
    match err {
        RegistryError::Invariant {
            kind: InvariantKind::Check | InvariantKind::NotNull,
            ..
        }
        | RegistryError::TemplateMisfit => code(ErrorCode::NotApprovable),
        RegistryError::Invariant {
            kind:
                InvariantKind::ForeignKey
                | InvariantKind::AssignmentActive
                | InvariantKind::EgressEntryEnabled
                | InvariantKind::SameTenantOperation
                | InvariantKind::DistinctApprover,
            ..
        }
        | RegistryError::NotFound
        | RegistryError::StaleRevision
        | RegistryError::AlreadyExists { .. }
        | RegistryError::Guard
        | RegistryError::UnreadableTimestamp { .. }
        | RegistryError::Retry(_)
        | RegistryError::Other(_)
        | RegistryError::ReservedActorId
        | RegistryError::RequiredPredicate { .. } => from_registry(err),
    }
}

/// [`ApprovalError`]: the approve, cancel, reject and toggle. A refusal
/// of the stored plan's values, which a direct write gives as 400 (an
/// upload the plan's algorithms refuse, a private member in the plan's
/// provenance, a destination that is not canonical, an algorithm name a
/// source may not add, a check or not-null constraint, an operator plan's
/// key or trust anchor reference, an operator or a binding an operator
/// plan names that does not exist), is 409
/// `not_approvable` here: the approver submitted none
/// of them, and no retry of the approve can succeed. So is a refusal of an
/// approved write by the stored state that the approver cannot fix: a
/// target that moved since the request, a unique value already taken, and
/// a keyset version's overlap or the cap, and a trust source plan's keyset
/// that is not the tenant's (the operator, egress, grant, keyset and trust
/// source kinds; not the toggle's [`ApprovalError::StaleRevision`]).
pub fn from_approval(err: &ApprovalError) -> AdminHttpError {
    match err {
        ApprovalError::Unauthorized | ApprovalError::SelfApproval => code(ErrorCode::Forbidden),
        ApprovalError::NotFound => AdminHttpError::NOT_FOUND,
        ApprovalError::NotApprovable(
            NotApprovableReason::Consumed
            | NotApprovableReason::Revoked
            | NotApprovableReason::Expired
            | NotApprovableReason::WrongKind,
        ) => code(ErrorCode::NotApprovable),
        ApprovalError::EchoMismatch | ApprovalError::RequesterNotAuthorized => {
            code(ErrorCode::Conflict)
        }
        ApprovalError::StaleRevision => code(ErrorCode::StaleRevision),
        ApprovalError::PlanIntegrity | ApprovalError::UnsupportedIsolation => {
            code(ErrorCode::ServerError)
        }
        // See [`from_admin_write`].
        ApprovalError::PolicyUnavailable => AdminHttpError::retry(ErrorCode::AuthUnavailable),
        ApprovalError::WideningNotAcknowledged => code(ErrorCode::WideningNotAcknowledged),
        ApprovalError::Keyset(
            KeysetWriteError::Upload(_) | KeysetWriteError::PrivateMemberInProvenance,
        )
        | ApprovalError::Source(
            SourceWriteError::InvalidDestination { .. } | SourceWriteError::AlgorithmName { .. },
        ) => code(ErrorCode::NotApprovable),
        // The plan's key, refused at the approve as the direct write refuses
        // it, and a plan naming an operator or a binding that does not
        // exist: a refusal by the stored state, which no retry of the
        // approve fixes. Not 404, which would read as the operation missing.
        // So is a key the signature algorithm policy refuses since the
        // request (`docs/proposals/signature-algorithm-policy.md`, slice 2).
        //
        // A binding that moved since the request (`StaleRevision`: the
        // operation's expected revision is fixed, and a binding's revision
        // only grows) and a key or a binding already taken
        // (`AlreadyExists`, the unique keys the request does not read) are
        // refusals of the same kind: the approver cannot fix either, and
        // the operation stays pending until it is cancelled, rejected or
        // expires. So they are not `stale_revision` or `conflict`, which
        // read as the approver's own conflict to retry, but
        // `not_approvable`: this operation can no longer be applied, cancel
        // or reject it (S5d). A `Retry` (`40001`,
        // `40P01`, two approvals that each enable the other's
        // `security_admin` binding included) stays the retryable 503.
        ApprovalError::Operator(
            AdminWriteError::PublicKey(_)
            | AdminWriteError::InvalidTrustAnchorRef
            | AdminWriteError::AlgorithmRefused
            | AdminWriteError::Registry(
                RegistryError::NotFound
                | RegistryError::StaleRevision
                | RegistryError::AlreadyExists { .. },
            ),
        ) => code(ErrorCode::NotApprovable),
        // The egress kinds, as the operator kinds
        // (`docs/proposals/egress-gated-operation-kinds.md`, section 6): an
        // entry that moved since the request (`StaleRevision`), a pair or an
        // ID already taken (`AlreadyExists`, at the request already, which a
        // create does not refuse, or since) and an entry gone (`NotFound`).
        // So is a destination the rule refuses (inferred): a create plan's,
        // which a plan written outside the service holds, and so does a plan
        // requested before a stricter rule shipped, or an enable's stored
        // one, which is immutable; the approver can fix neither.
        ApprovalError::Egress(
            AdminWriteError::InvalidDestination
            | AdminWriteError::InvalidStoredDestination
            | AdminWriteError::Registry(
                RegistryError::NotFound
                | RegistryError::StaleRevision
                | RegistryError::AlreadyExists { .. },
            ),
        ) => code(ErrorCode::NotApprovable),
        // The keyset and trust source kinds, for the same reason (lead
        // ruling, 2026-12-12): a version or source that moved since the
        // request (`StaleRevision`), a name, a cluster or an ID already
        // taken (`AlreadyExists`), and a version that would now overlap an
        // enabled one (a `kid` or key taken in its window) or pass the cap
        // of enabled versions: the approver can change neither the plan nor
        // the tenant's versions, so `not_approvable`, and the operation stays
        // pending. The direct writes keep `stale_revision` and `conflict`
        // ([`from_keyset_write`], [`from_source_write`]); a `Retry` stays the
        // retryable 503.
        ApprovalError::Keyset(
            KeysetWriteError::Overlap(_)
            | KeysetWriteError::TooManyEnabledVersions
            | KeysetWriteError::Registry(
                RegistryError::StaleRevision | RegistryError::AlreadyExists { .. },
            ),
        )
        | ApprovalError::Source(SourceWriteError::Registry(
            RegistryError::StaleRevision
            | RegistryError::AlreadyExists { .. }
            | RegistryError::TemplateMisfit,
        )) => code(ErrorCode::NotApprovable),
        // A trust source plan's `jwks_keyset_id` that names no keyset of
        // the tenant (`ForeignKey`): the create checked no foreign key at
        // the request, and the approver can neither change the plan nor
        // make another tenant's keyset the tenant's, so it can never apply
        // (lead ruling, 2026-12-12). The egress refusals at the approve
        // (`EgressNotAllowed`, `EgressEntryEnabled`) stay `conflict`: an
        // instance-level entry change fixes them, as `tenant_disabled`.
        ApprovalError::Source(SourceWriteError::Registry(RegistryError::Invariant {
            kind: InvariantKind::ForeignKey,
            ..
        })) => code(ErrorCode::NotApprovable),
        // The grant kinds (`docs/proposals/workload-admin-routes.md`, "The
        // pending path"), as the egress kinds: a grant or a stored object
        // of a create plan that moved since the request (`StaleRevision`)
        // or is gone (`NotFound`), a name or an ID already taken
        // (`AlreadyExists`), a delete's grant enabled since the request or
        // an impersonation grant (`Guard`), and a reference the stored state
        // now refuses: an actor, a target or a binding the insert's foreign
        // keys refuse (`ForeignKey`), an assignment disabled since
        // (`AssignmentActive`), a value a `0004` check refuses (`Check`,
        // `NotNull`). The approver can fix none of them; the operation stays
        // pending. A disabled tenant stays `tenant_disabled` and a `Retry`
        // the retryable 503.
        ApprovalError::Grant(AdminWriteError::Registry(
            RegistryError::NotFound
            | RegistryError::StaleRevision
            | RegistryError::AlreadyExists { .. }
            | RegistryError::Guard
            | RegistryError::Invariant {
                kind:
                    InvariantKind::ForeignKey
                    | InvariantKind::AssignmentActive
                    | InvariantKind::Check
                    | InvariantKind::NotNull,
                ..
            },
        )) => code(ErrorCode::NotApprovable),
        // The binding kinds (S3c-3b), as the grant kinds: a binding, a trust
        // source or a workload principal of the plan that moved since the
        // request (`StaleRevision`) or is gone (`NotFound`, or the insert's
        // `ForeignKey`), a name or an ID already taken (`AlreadyExists`), a
        // delete's binding enabled since the request or referenced since
        // (`Guard`), a value a `0004` check refuses (`Check`, `NotNull`),
        // and a policy without a predicate its profile requires
        // (`RequiredPredicate`, which a direct write gives as 400: the
        // approver submitted none of it). A disabled tenant stays
        // `tenant_disabled` and a `Retry` the retryable 503.
        ApprovalError::Binding(AdminWriteError::Registry(
            RegistryError::NotFound
            | RegistryError::StaleRevision
            | RegistryError::AlreadyExists { .. }
            | RegistryError::Guard
            | RegistryError::RequiredPredicate { .. }
            | RegistryError::TemplateMisfit
            | RegistryError::Invariant {
                kind:
                    InvariantKind::ForeignKey
                    | InvariantKind::AssignmentActive
                    | InvariantKind::Check
                    | InvariantKind::NotNull,
                ..
            },
        )) => code(ErrorCode::NotApprovable),
        ApprovalError::Keyset(KeysetWriteError::Registry(err))
        | ApprovalError::Source(SourceWriteError::Registry(err))
        | ApprovalError::Operator(AdminWriteError::Registry(err))
        | ApprovalError::Egress(AdminWriteError::Registry(err))
        | ApprovalError::Grant(AdminWriteError::Registry(err))
        | ApprovalError::Binding(AdminWriteError::Registry(err))
        | ApprovalError::Registry(err) => from_applied_registry(err),
        ApprovalError::Operator(
            err @ (AdminWriteError::Unauthorized
            | AdminWriteError::UnsupportedIsolation
            | AdminWriteError::PrincipalKindNotAllowed
            | AdminWriteError::TenantDisabled
            | AdminWriteError::LastSecurityAdmin
            | AdminWriteError::InvalidDestination
            | AdminWriteError::InvalidStoredDestination
            | AdminWriteError::WideningNotAcknowledged
            | AdminWriteError::PolicyUnavailable
            | AdminWriteError::SecondApproverRequired
            | AdminWriteError::ListSetTooLarge
            | AdminWriteError::ListSetFull
            | AdminWriteError::InvalidConstraintSchema
            | AdminWriteError::UnknownResourceDimension
            | AdminWriteError::RequiredDimensionInUse
            | AdminWriteError::InvalidKeyReference
            | AdminWriteError::InvalidKeyValidity
            | AdminWriteError::AuditSinkRequired
            | AdminWriteError::IssuerKeyNotPromotable
            | AdminWriteError::IssuerKeyNotRetirable
            | AdminWriteError::Id(_)),
        ) => from_admin_write(err),
        // Every other variant, named so that a new one fails the build.
        ApprovalError::Grant(
            err @ (AdminWriteError::Unauthorized
            | AdminWriteError::UnsupportedIsolation
            | AdminWriteError::PrincipalKindNotAllowed
            | AdminWriteError::TenantDisabled
            | AdminWriteError::LastSecurityAdmin
            | AdminWriteError::InvalidDestination
            | AdminWriteError::InvalidStoredDestination
            | AdminWriteError::InvalidTrustAnchorRef
            | AdminWriteError::AlgorithmRefused
            | AdminWriteError::WideningNotAcknowledged
            | AdminWriteError::PolicyUnavailable
            | AdminWriteError::SecondApproverRequired
            | AdminWriteError::ListSetTooLarge
            | AdminWriteError::ListSetFull
            | AdminWriteError::InvalidConstraintSchema
            | AdminWriteError::UnknownResourceDimension
            | AdminWriteError::RequiredDimensionInUse
            | AdminWriteError::InvalidKeyReference
            | AdminWriteError::InvalidKeyValidity
            | AdminWriteError::AuditSinkRequired
            | AdminWriteError::IssuerKeyNotPromotable
            | AdminWriteError::IssuerKeyNotRetirable
            | AdminWriteError::PublicKey(_)
            | AdminWriteError::Id(_)),
        )
        | ApprovalError::Binding(
            err @ (AdminWriteError::Unauthorized
            | AdminWriteError::UnsupportedIsolation
            | AdminWriteError::PrincipalKindNotAllowed
            | AdminWriteError::TenantDisabled
            | AdminWriteError::LastSecurityAdmin
            | AdminWriteError::InvalidDestination
            | AdminWriteError::InvalidStoredDestination
            | AdminWriteError::InvalidTrustAnchorRef
            | AdminWriteError::AlgorithmRefused
            | AdminWriteError::WideningNotAcknowledged
            | AdminWriteError::PolicyUnavailable
            | AdminWriteError::SecondApproverRequired
            | AdminWriteError::ListSetTooLarge
            | AdminWriteError::ListSetFull
            | AdminWriteError::InvalidConstraintSchema
            | AdminWriteError::UnknownResourceDimension
            | AdminWriteError::RequiredDimensionInUse
            | AdminWriteError::InvalidKeyReference
            | AdminWriteError::InvalidKeyValidity
            | AdminWriteError::AuditSinkRequired
            | AdminWriteError::IssuerKeyNotPromotable
            | AdminWriteError::IssuerKeyNotRetirable
            | AdminWriteError::PublicKey(_)
            | AdminWriteError::Id(_)),
        ) => from_admin_write(err),
        ApprovalError::Egress(
            err @ (AdminWriteError::Unauthorized
            | AdminWriteError::UnsupportedIsolation
            | AdminWriteError::PrincipalKindNotAllowed
            | AdminWriteError::TenantDisabled
            | AdminWriteError::LastSecurityAdmin
            | AdminWriteError::InvalidTrustAnchorRef
            | AdminWriteError::AlgorithmRefused
            | AdminWriteError::WideningNotAcknowledged
            | AdminWriteError::PolicyUnavailable
            | AdminWriteError::SecondApproverRequired
            | AdminWriteError::ListSetTooLarge
            | AdminWriteError::ListSetFull
            | AdminWriteError::InvalidConstraintSchema
            | AdminWriteError::UnknownResourceDimension
            | AdminWriteError::RequiredDimensionInUse
            | AdminWriteError::InvalidKeyReference
            | AdminWriteError::InvalidKeyValidity
            | AdminWriteError::AuditSinkRequired
            | AdminWriteError::IssuerKeyNotPromotable
            | AdminWriteError::IssuerKeyNotRetirable
            | AdminWriteError::PublicKey(_)
            | AdminWriteError::Id(_)),
        ) => from_admin_write(err),
        ApprovalError::Keyset(
            err @ (KeysetWriteError::Unauthorized
            | KeysetWriteError::StoredVersion { .. }
            | KeysetWriteError::StoredFingerprintMismatch
            | KeysetWriteError::UnsupportedIsolation
            | KeysetWriteError::WorkerUnavailable
            | KeysetWriteError::ValidationBusy
            | KeysetWriteError::WideningNotAcknowledged
            | KeysetWriteError::PolicyUnavailable
            | KeysetWriteError::TenantDisabled),
        ) => from_keyset_write(err),
        ApprovalError::Source(
            err @ (SourceWriteError::Unauthorized
            | SourceWriteError::EgressNotAllowed { .. }
            | SourceWriteError::UnsupportedIsolation
            | SourceWriteError::WideningNotAcknowledged
            | SourceWriteError::PolicyUnavailable
            | SourceWriteError::TenantDisabled),
        ) => from_source_write(err),
    }
}

/// [`OperationReadError`]: the operation reads.
pub fn from_operation_read(err: &OperationReadError) -> AdminHttpError {
    match err {
        // The presented key names no usable credential (ERR-010).
        OperationReadError::Unauthenticated => AdminHttpError::UNAUTHENTICATED,
        OperationReadError::Unauthorized => code(ErrorCode::Forbidden),
        OperationReadError::NotFound => AdminHttpError::NOT_FOUND,
        OperationReadError::PlanIntegrity => code(ErrorCode::ServerError),
        OperationReadError::Registry(err) => from_registry(err),
    }
}

macro_rules! from_family {
    ($($error:ty => $function:ident),* $(,)?) => {
        $(
            impl From<&$error> for AdminHttpError {
                fn from(err: &$error) -> Self {
                    $function(err)
                }
            }
        )*
    };
}

from_family!(
    IdError => from_id,
    IdentityError => from_identity,
    RegistryError => from_registry,
    AdminWriteError => from_admin_write,
    KeysetWriteError => from_keyset_write,
    SourceWriteError => from_source_write,
    ApprovalError => from_approval,
    OperationReadError => from_operation_read,
);

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use axum::body::to_bytes;

    use super::*;
    use crate::jwk::{
        DEFAULT_ALLOWED_ALGORITHMS, JwkSetError, KeysetVersion, OverlapError, VersionStatus,
        check_version_overlap, parse_jwk_set,
    };

    const UNAUTHENTICATED: (u16, &str, bool) = (401, "unauthenticated", false);
    const FORBIDDEN: (u16, &str, bool) = (403, "forbidden", false);
    const NOT_FOUND: (u16, &str, bool) = (404, "not_found", false);
    const INVALID: (u16, &str, bool) = (400, "invalid_request", false);
    const STALE: (u16, &str, bool) = (409, "stale_revision", false);
    const CONFLICT: (u16, &str, bool) = (409, "conflict", false);
    const NOT_APPROVABLE: (u16, &str, bool) = (409, "not_approvable", false);
    const TENANT_DISABLED: (u16, &str, bool) = (409, "tenant_disabled", false);
    const WIDENING: (u16, &str, bool) = (422, "widening_not_acknowledged", false);
    const SERVER: (u16, &str, bool) = (500, "server_error", false);
    const UNAVAILABLE: (u16, &str, bool) = (503, "auth_unavailable", false);
    const RETRY: (u16, &str, bool) = (503, "auth_unavailable", true);

    fn seen(err: AdminHttpError) -> (u16, &'static str, bool) {
        (
            err.status().as_u16(),
            err.code().as_str(),
            err.retry_after().is_some(),
        )
    }

    #[track_caller]
    fn check<E: std::fmt::Debug>(
        map: impl Fn(&E) -> AdminHttpError,
        rows: Vec<(E, (u16, &str, bool))>,
        variants: usize,
    ) {
        let mut names = BTreeSet::new();
        for (err, expected) in &rows {
            assert_eq!(seen(map(err)), *expected, "{err:?}");
            let debug = format!("{err:?}");
            names.insert(debug.split(['(', ' ']).next().unwrap().to_owned());
        }
        assert_eq!(names.len(), variants, "a variant is missing: {names:?}");
    }

    fn other() -> sqlx::Error {
        sqlx::Error::PoolTimedOut
    }

    /// A database error with a chosen SQLSTATE and constraint, whose text
    /// stands for a value of the row.
    #[derive(Debug)]
    struct FakeDbError {
        code: Option<&'static str>,
        constraint: Option<&'static str>,
    }

    impl std::fmt::Display for FakeDbError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Key (id)=(ten_secret_marker) failed")
        }
    }

    impl std::error::Error for FakeDbError {}

    impl sqlx::error::DatabaseError for FakeDbError {
        fn message(&self) -> &str {
            "ten_secret_marker"
        }
        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            self.code.map(std::borrow::Cow::Borrowed)
        }
        fn constraint(&self) -> Option<&str> {
            self.constraint
        }
        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    /// The registry's error for a database error of `code` naming
    /// `constraint`, as the registry classifies it.
    fn database(code: &'static str, constraint: Option<&'static str>) -> RegistryError {
        RegistryError::from(sqlx::Error::database(FakeDbError {
            code: Some(code),
            constraint,
        }))
    }

    /// Every registry variant and every invariant kind.
    fn registry_rows() -> Vec<(RegistryError, (u16, &'static str, bool))> {
        let invariant = |kind| RegistryError::Invariant {
            kind,
            constraint: None,
        };
        vec![
            (RegistryError::NotFound, NOT_FOUND),
            (RegistryError::StaleRevision, STALE),
            (
                RegistryError::AlreadyExists {
                    constraint: "tenant_pkey",
                },
                CONFLICT,
            ),
            (invariant(InvariantKind::ForeignKey), CONFLICT),
            (invariant(InvariantKind::Check), INVALID),
            (invariant(InvariantKind::NotNull), INVALID),
            (invariant(InvariantKind::AssignmentActive), CONFLICT),
            (invariant(InvariantKind::EgressEntryEnabled), CONFLICT),
            (invariant(InvariantKind::SameTenantOperation), SERVER),
            (invariant(InvariantKind::DistinctApprover), SERVER),
            (RegistryError::Guard, CONFLICT),
            (
                RegistryError::UnreadableTimestamp {
                    table: "tenant",
                    column: "created_at",
                    id: "ten_secret".into(),
                },
                SERVER,
            ),
            (RegistryError::Retry(other()), RETRY),
            (RegistryError::Other(other()), UNAVAILABLE),
            (RegistryError::ReservedActorId, INVALID),
            (
                RegistryError::RequiredPredicate {
                    claim: "repository_owner_id",
                    problem: crate::persistence::registry::PredicateProblem::Empty,
                },
                INVALID,
            ),
        ]
    }

    /// A guard that a new [`InvariantKind`] fails to compile here too,
    /// beside [`from_invariant`]: the table above must list it.
    #[test]
    fn every_invariant_kind_is_in_the_table() {
        let listed: Vec<InvariantKind> = registry_rows()
            .into_iter()
            .filter_map(|(err, _)| match err {
                RegistryError::Invariant { kind, .. } => Some(kind),
                _ => None,
            })
            .collect();
        for kind in &listed {
            match kind {
                InvariantKind::ForeignKey
                | InvariantKind::Check
                | InvariantKind::NotNull
                | InvariantKind::AssignmentActive
                | InvariantKind::EgressEntryEnabled
                | InvariantKind::SameTenantOperation
                | InvariantKind::DistinctApprover => {}
            }
        }
        assert_eq!(listed.len(), 7);
    }

    #[test]
    fn the_registry_table() {
        check(from_registry, registry_rows(), 10);
    }

    /// What the registry leaves in `Other`: an unavailable store is 503, a
    /// lock or statement timeout 503 with `Retry-After`, everything else
    /// (a decode failure, an unknown SQLSTATE, a constraint the registry
    /// does not know) 500. `40001` and `40P01` are the registry's `Retry`.
    #[test]
    fn the_store_failure_table() {
        let io = || std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        let unavailable = [
            sqlx::Error::Io(io()),
            sqlx::Error::Tls(io().into()),
            sqlx::Error::PoolTimedOut,
            sqlx::Error::PoolClosed,
        ];
        for err in unavailable {
            let err = RegistryError::Other(err);
            assert_eq!(seen(from_registry(&err)), UNAVAILABLE, "{err:?}");
        }
        let rows = [
            // Class 08, connection_exception.
            ("08000", UNAVAILABLE),
            ("08003", UNAVAILABLE),
            ("08006", UNAVAILABLE),
            ("08P01", UNAVAILABLE),
            // Class 53, insufficient_resources.
            ("53000", UNAVAILABLE),
            ("53100", UNAVAILABLE),
            ("53200", UNAVAILABLE),
            ("53300", UNAVAILABLE),
            // The prefix `57P0` (a prefix match), whose defined codes are
            // 57P01 to 57P05: shutdown, startup, a dropped database, an
            // idle session timeout.
            ("57P01", UNAVAILABLE),
            ("57P02", UNAVAILABLE),
            ("57P03", UNAVAILABLE),
            ("57P04", UNAVAILABLE),
            ("57P05", UNAVAILABLE),
            // A lock or statement timeout: retried as a `Retry` is.
            ("55P03", RETRY),
            ("57014", RETRY),
            // The registry's own `Retry`.
            ("40001", RETRY),
            ("40P01", RETRY),
            // Everything else: a server error.
            ("57000", SERVER),
            ("55000", SERVER),
            ("55006", SERVER),
            ("40002", SERVER),
            ("22021", SERVER),
            ("22003", SERVER),
            ("54000", SERVER),
            ("42P01", SERVER),
            ("XX000", SERVER),
            ("5", SERVER),
            ("", SERVER),
        ];
        for (code, expected) in rows {
            let err = database(code, None);
            assert!(
                matches!(err, RegistryError::Other(_) | RegistryError::Retry(_)),
                "{code}: {err:?}"
            );
            assert_eq!(seen(from_registry(&err)), expected, "{code}");
        }
        // A database error without a SQLSTATE.
        let err = RegistryError::Other(sqlx::Error::database(FakeDbError {
            code: None,
            constraint: None,
        }));
        assert_eq!(seen(from_registry(&err)), SERVER);
        // A constraint violation the registry does not know is `Other`, a
        // server error, not the 400 or 409 of a known one.
        for code in ["23505", "23503", "23514"] {
            let err = database(code, Some("not_a_known_constraint"));
            assert!(matches!(err, RegistryError::Other(_)), "{code}: {err:?}");
            assert_eq!(seen(from_registry(&err)), SERVER, "{code}");
            let known = database(code, Some("tenant_pkey"));
            assert!(!matches!(known, RegistryError::Other(_)), "{code}");
        }
        // A decode, encode or protocol failure, and the other non-database
        // errors.
        for err in [
            sqlx::Error::Decode("bad".into()),
            sqlx::Error::Encode("bad".into()),
            sqlx::Error::ColumnDecode {
                index: "status".into(),
                source: "bad".into(),
            },
            sqlx::Error::Protocol("bad".into()),
            sqlx::Error::RowNotFound,
            sqlx::Error::ColumnNotFound("status".into()),
            sqlx::Error::WorkerCrashed,
        ] {
            let err = RegistryError::from(err);
            assert!(matches!(err, RegistryError::Other(_)), "{err:?}");
            assert_eq!(seen(from_registry(&err)), SERVER, "{err:?}");
        }
        // Every family passes a store failure through.
        let timeout = || database("57014", None);
        assert_eq!(seen(from_admin_write(&timeout().into())), RETRY);
        assert_eq!(
            seen(from_operation_read(
                &OperationReadError::Registry(timeout())
            )),
            RETRY
        );
        let decode = || RegistryError::Other(sqlx::Error::Decode("bad".into()));
        assert_eq!(
            seen(from_approval(&ApprovalError::Registry(decode()))),
            SERVER
        );
        assert_eq!(
            seen(from_keyset_write(&KeysetWriteError::Registry(decode()))),
            SERVER
        );
        assert_eq!(
            seen(from_source_write(&SourceWriteError::Registry(database(
                "08006", None
            )))),
            UNAVAILABLE
        );
    }

    #[test]
    fn the_id_and_identity_tables() {
        check(
            from_id,
            vec![
                (IdError::SourceFailed, SERVER),
                (IdError::Exhausted, SERVER),
            ],
            2,
        );
        check(
            from_identity,
            vec![
                (IdentityError::Empty, INVALID),
                (IdentityError::TooLarge, INVALID),
                (IdentityError::Truncated, INVALID),
                (IdentityError::NotDer, INVALID),
                (IdentityError::TrailingBytes, INVALID),
                (IdentityError::NotSpki, INVALID),
                (IdentityError::UnsupportedKey, INVALID),
            ],
            7,
        );
    }

    #[test]
    fn the_admin_write_table() {
        let mut rows = admin_write_rows();
        rows.extend(
            registry_rows()
                .into_iter()
                .map(|(err, expected)| (AdminWriteError::Registry(err), expected)),
        );
        check(from_admin_write, rows, 25);
    }

    /// Every [`AdminWriteError`] but a registry error, with its response.
    fn admin_write_rows() -> Vec<(AdminWriteError, (u16, &'static str, bool))> {
        vec![
            (AdminWriteError::Unauthorized, FORBIDDEN),
            (AdminWriteError::UnsupportedIsolation, SERVER),
            (AdminWriteError::PrincipalKindNotAllowed, FORBIDDEN),
            (AdminWriteError::TenantDisabled, TENANT_DISABLED),
            (AdminWriteError::InvalidDestination, INVALID),
            (AdminWriteError::InvalidTrustAnchorRef, INVALID),
            (AdminWriteError::LastSecurityAdmin, CONFLICT),
            (AdminWriteError::InvalidStoredDestination, CONFLICT),
            (AdminWriteError::WideningNotAcknowledged, WIDENING),
            (AdminWriteError::SecondApproverRequired, CONFLICT),
            (AdminWriteError::PolicyUnavailable, RETRY),
            (AdminWriteError::PublicKey(IdentityError::NotDer), INVALID),
            (AdminWriteError::AlgorithmRefused, INVALID),
            (AdminWriteError::ListSetTooLarge, INVALID),
            (AdminWriteError::ListSetFull, CONFLICT),
            (AdminWriteError::InvalidConstraintSchema, INVALID),
            (AdminWriteError::UnknownResourceDimension, CONFLICT),
            (AdminWriteError::RequiredDimensionInUse, CONFLICT),
            (AdminWriteError::InvalidKeyReference, INVALID),
            (AdminWriteError::InvalidKeyValidity, INVALID),
            (AdminWriteError::AuditSinkRequired, CONFLICT),
            (AdminWriteError::IssuerKeyNotPromotable, CONFLICT),
            (AdminWriteError::IssuerKeyNotRetirable, CONFLICT),
            (AdminWriteError::Id(IdError::SourceFailed), SERVER),
            (AdminWriteError::Id(IdError::Exhausted), SERVER),
        ]
    }

    /// An [`OverlapError`] from two versions that give one `kid` two keys.
    fn overlap() -> OverlapError {
        let set = |x: &str| {
            let set = serde_json::json!({
                "keys": [{"kty": "OKP", "crv": "Ed25519", "x": x, "kid": "k1"}],
            });
            parse_jwk_set(&set, DEFAULT_ALLOWED_ALGORITHMS).unwrap()
        };
        let first = set("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
        let second = set("UfRYmkzHj6GwuLYsI-tTkGiXTCnuDGoilEBRjZFj8OQ");
        let version = |id, keys| KeysetVersion {
            id,
            effective_at: std::time::UNIX_EPOCH,
            expires_at: None,
            status: VersionStatus::Enabled,
            keys,
        };
        check_version_overlap(&version("ver_2", &second), &[version("ver_1", &first)]).unwrap_err()
    }

    fn keyset_rows() -> Vec<(KeysetWriteError, (u16, &'static str, bool))> {
        vec![
            (KeysetWriteError::Unauthorized, FORBIDDEN),
            (KeysetWriteError::Upload(JwkSetError::NoKeys), INVALID),
            (KeysetWriteError::Overlap(overlap()), CONFLICT),
            (
                KeysetWriteError::StoredVersion {
                    version_id: "ver_secret".into(),
                    error: JwkSetError::NotJson,
                },
                SERVER,
            ),
            (KeysetWriteError::StoredFingerprintMismatch, SERVER),
            (KeysetWriteError::TooManyEnabledVersions, CONFLICT),
            (KeysetWriteError::PrivateMemberInProvenance, INVALID),
            (KeysetWriteError::UnsupportedIsolation, SERVER),
            (KeysetWriteError::WorkerUnavailable, UNAVAILABLE),
            (KeysetWriteError::ValidationBusy, RETRY),
            (KeysetWriteError::WideningNotAcknowledged, WIDENING),
            (KeysetWriteError::PolicyUnavailable, RETRY),
            (KeysetWriteError::TenantDisabled, TENANT_DISABLED),
            (
                KeysetWriteError::Registry(RegistryError::StaleRevision),
                STALE,
            ),
        ]
    }

    fn source_rows() -> Vec<(SourceWriteError, (u16, &'static str, bool))> {
        vec![
            (SourceWriteError::Unauthorized, FORBIDDEN),
            (
                SourceWriteError::InvalidDestination {
                    member: "discovery_url",
                },
                INVALID,
            ),
            (
                SourceWriteError::EgressNotAllowed {
                    member: "discovery_url",
                },
                CONFLICT,
            ),
            (
                SourceWriteError::AlgorithmName {
                    member: "algorithms",
                    reason: AlgorithmNameReason::Unknown,
                },
                INVALID,
            ),
            (SourceWriteError::UnsupportedIsolation, SERVER),
            (SourceWriteError::WideningNotAcknowledged, WIDENING),
            (SourceWriteError::PolicyUnavailable, RETRY),
            (SourceWriteError::TenantDisabled, TENANT_DISABLED),
            (
                SourceWriteError::Registry(RegistryError::NotFound),
                NOT_FOUND,
            ),
            (
                SourceWriteError::Registry(RegistryError::TemplateMisfit),
                CONFLICT,
            ),
        ]
    }

    #[test]
    fn the_keyset_and_source_tables() {
        check(from_keyset_write, keyset_rows(), 14);
        check(from_source_write, source_rows(), 9);
    }

    #[test]
    fn the_approval_table() {
        let mut rows = vec![
            (ApprovalError::Unauthorized, FORBIDDEN),
            (ApprovalError::NotFound, NOT_FOUND),
            (
                ApprovalError::NotApprovable(NotApprovableReason::Consumed),
                NOT_APPROVABLE,
            ),
            (
                ApprovalError::NotApprovable(NotApprovableReason::Revoked),
                NOT_APPROVABLE,
            ),
            (
                ApprovalError::NotApprovable(NotApprovableReason::Expired),
                NOT_APPROVABLE,
            ),
            (
                ApprovalError::NotApprovable(NotApprovableReason::WrongKind),
                NOT_APPROVABLE,
            ),
            (ApprovalError::SelfApproval, FORBIDDEN),
            (ApprovalError::EchoMismatch, CONFLICT),
            (ApprovalError::RequesterNotAuthorized, CONFLICT),
            (ApprovalError::PlanIntegrity, SERVER),
            (ApprovalError::PolicyUnavailable, RETRY),
            (ApprovalError::StaleRevision, STALE),
            (ApprovalError::UnsupportedIsolation, SERVER),
            (ApprovalError::WideningNotAcknowledged, WIDENING),
        ];
        // Inside an approval, a refusal of the stored plan's values is
        // 409 `not_approvable`, not the direct write's 400; every other
        // row maps as in its family.
        let stored = |err: &RegistryError, expected| match err {
            RegistryError::Invariant {
                kind: InvariantKind::Check | InvariantKind::NotNull,
                ..
            } => NOT_APPROVABLE,
            _ => expected,
        };
        // A moved target, a unique value taken, an overlap and the cap are
        // refusals by the stored state that the approver cannot fix: 409
        // `not_approvable`, not the direct write's `stale_revision` or
        // `conflict` (lead ruling, 2026-12-12).
        let unfixable = |err: &RegistryError, expected| match err {
            RegistryError::StaleRevision | RegistryError::AlreadyExists { .. } => NOT_APPROVABLE,
            _ => stored(err, expected),
        };
        rows.extend(keyset_rows().into_iter().map(|(err, expected)| {
            let expected = match &err {
                KeysetWriteError::Upload(_)
                | KeysetWriteError::PrivateMemberInProvenance
                | KeysetWriteError::Overlap(_)
                | KeysetWriteError::TooManyEnabledVersions => NOT_APPROVABLE,
                KeysetWriteError::Registry(err) => unfixable(err, expected),
                _ => expected,
            };
            (ApprovalError::Keyset(err), expected)
        }));
        rows.extend(source_rows().into_iter().map(|(err, expected)| {
            let expected = match &err {
                SourceWriteError::InvalidDestination { .. }
                | SourceWriteError::AlgorithmName { .. } => NOT_APPROVABLE,
                // Direct: 409 `conflict`, by the stored bindings.
                SourceWriteError::Registry(RegistryError::TemplateMisfit) => NOT_APPROVABLE,
                SourceWriteError::Registry(err) => unfixable(err, expected),
                _ => expected,
            };
            (ApprovalError::Source(err), expected)
        }));
        // The approval's own registry errors (the operation row, the audit
        // head; the cancel, reject and toggle too) keep their family's
        // `stale_revision` and `conflict`.
        for (err, expected) in registry_rows() {
            let expected = stored(&err, expected);
            rows.push((ApprovalError::Registry(err), expected));
        }
        for (err, expected) in registry_rows() {
            let expected = unfixable(&err, expected);
            rows.push((
                ApprovalError::Keyset(KeysetWriteError::Registry(err)),
                expected,
            ));
        }
        for (err, expected) in registry_rows() {
            // A source plan's foreign key (a keyset that is not the
            // tenant's) can never apply either; the keyset kind has none.
            let expected = match &err {
                RegistryError::Invariant {
                    kind: InvariantKind::ForeignKey,
                    ..
                } => NOT_APPROVABLE,
                _ => unfixable(&err, expected),
            };
            rows.push((
                ApprovalError::Source(SourceWriteError::Registry(err)),
                expected,
            ));
        }
        // An operator write's: the plan's key refused is a refusal by the
        // stored state; a disabled tenant 409 `tenant_disabled`, as the
        // direct write's.
        rows.extend(admin_write_rows().into_iter().map(|(err, expected)| {
            let expected = match &err {
                AdminWriteError::PublicKey(_)
                | AdminWriteError::InvalidTrustAnchorRef
                | AdminWriteError::AlgorithmRefused => NOT_APPROVABLE,
                _ => expected,
            };
            (ApprovalError::Operator(err), expected)
        }));
        // A plan naming a missing operator or binding is 409
        // `not_approvable` too, not the 404 of a missing operation, and so
        // are a binding that moved and a key or binding already taken, not
        // the approver's `stale_revision` or `conflict` (S5d). A `Retry`
        // stays the retryable 503.
        for (err, expected) in registry_rows() {
            let expected = match &err {
                RegistryError::NotFound
                | RegistryError::StaleRevision
                | RegistryError::AlreadyExists { .. } => NOT_APPROVABLE,
                _ => stored(&err, expected),
            };
            rows.push((
                ApprovalError::Operator(AdminWriteError::Registry(err)),
                expected,
            ));
        }
        // An egress write's (`docs/proposals/egress-gated-operation-kinds.md`,
        // section 6): a destination the rule refuses, an entry gone or
        // moved, a pair or an ID taken are 409 `not_approvable`; every
        // other maps as the direct write's, a `Retry` the retryable 503.
        rows.extend(admin_write_rows().into_iter().map(|(err, expected)| {
            let expected = match &err {
                AdminWriteError::InvalidDestination | AdminWriteError::InvalidStoredDestination => {
                    NOT_APPROVABLE
                }
                _ => expected,
            };
            (ApprovalError::Egress(err), expected)
        }));
        for (err, expected) in registry_rows() {
            let expected = match &err {
                RegistryError::NotFound
                | RegistryError::StaleRevision
                | RegistryError::AlreadyExists { .. } => NOT_APPROVABLE,
                _ => stored(&err, expected),
            };
            rows.push((
                ApprovalError::Egress(AdminWriteError::Registry(err)),
                expected,
            ));
        }
        // A grant write's (`docs/proposals/workload-admin-routes.md`, "The
        // pending path"): a grant or a stored object moved or gone, a name
        // or an ID taken, a guard, and a reference or a value the stored
        // state refuses are 409 `not_approvable`; every other maps as the
        // direct write's, a disabled tenant `tenant_disabled` and a `Retry`
        // the retryable 503.
        rows.extend(
            admin_write_rows()
                .into_iter()
                .map(|(err, expected)| (ApprovalError::Grant(err), expected)),
        );
        for (err, expected) in registry_rows() {
            let expected = match &err {
                RegistryError::NotFound
                | RegistryError::StaleRevision
                | RegistryError::AlreadyExists { .. }
                | RegistryError::Guard
                | RegistryError::Invariant {
                    kind:
                        InvariantKind::ForeignKey
                        | InvariantKind::AssignmentActive
                        | InvariantKind::Check
                        | InvariantKind::NotNull,
                    ..
                } => NOT_APPROVABLE,
                _ => stored(&err, expected),
            };
            rows.push((
                ApprovalError::Grant(AdminWriteError::Registry(err)),
                expected,
            ));
        }
        // A binding write's (S3c-3b): as a grant write's, and a policy
        // without a predicate its profile requires is 409 `not_approvable`
        // too, not the direct write's 400.
        rows.extend(
            admin_write_rows()
                .into_iter()
                .map(|(err, expected)| (ApprovalError::Binding(err), expected)),
        );
        for (err, expected) in registry_rows() {
            let expected = match &err {
                RegistryError::NotFound
                | RegistryError::StaleRevision
                | RegistryError::AlreadyExists { .. }
                | RegistryError::Guard
                | RegistryError::RequiredPredicate { .. }
                | RegistryError::Invariant {
                    kind:
                        InvariantKind::ForeignKey
                        | InvariantKind::AssignmentActive
                        | InvariantKind::Check
                        | InvariantKind::NotNull,
                    ..
                } => NOT_APPROVABLE,
                _ => stored(&err, expected),
            };
            rows.push((
                ApprovalError::Binding(AdminWriteError::Registry(err)),
                expected,
            ));
        }
        check(from_approval, rows, 18);
        let binding = |err| ApprovalError::Binding(AdminWriteError::Registry(err));
        for code in ["40001", "40P01"] {
            assert_eq!(seen(from_approval(&binding(database(code, None)))), RETRY);
        }
        assert_eq!(
            seen(from_approval(&ApprovalError::Binding(
                AdminWriteError::TenantDisabled
            ))),
            TENANT_DISABLED
        );
        let grant = |err| ApprovalError::Grant(AdminWriteError::Registry(err));
        for code in ["40001", "40P01"] {
            assert_eq!(seen(from_approval(&grant(database(code, None)))), RETRY);
        }
        assert_eq!(
            seen(from_approval(&ApprovalError::Grant(
                AdminWriteError::TenantDisabled
            ))),
            TENANT_DISABLED
        );
        let egress = |err| ApprovalError::Egress(AdminWriteError::Registry(err));
        for constraint in [
            "egress_allowlist_entry_pkey",
            "egress_allowlist_entry_purpose_exact_destination_key",
        ] {
            let taken = RegistryError::AlreadyExists { constraint };
            assert_eq!(seen(from_approval(&egress(taken))), NOT_APPROVABLE);
        }
        for code in ["40001", "40P01"] {
            assert_eq!(seen(from_approval(&egress(database(code, None)))), RETRY);
        }
        // The approval refusals that no approver can fix, against the same
        // errors elsewhere: the direct writes keep `stale_revision` and
        // `conflict`, the toggle's approval `stale_revision`, and a deadlock
        // or serialization failure of an approval is retryable.
        let operator = |err| ApprovalError::Operator(AdminWriteError::Registry(err));
        let taken = || RegistryError::AlreadyExists {
            constraint: "admin_credential_public_identity_key",
        };
        assert_eq!(
            seen(from_approval(&operator(RegistryError::StaleRevision))),
            NOT_APPROVABLE
        );
        assert_eq!(seen(from_approval(&operator(taken()))), NOT_APPROVABLE);
        assert_eq!(
            seen(from_admin_write(&AdminWriteError::Registry(
                RegistryError::StaleRevision
            ))),
            STALE
        );
        assert_eq!(
            seen(from_admin_write(&AdminWriteError::Registry(taken()))),
            CONFLICT
        );
        assert_eq!(
            seen(from_approval(&operator(database("40P01", None)))),
            RETRY
        );
        let keyset = |err| ApprovalError::Keyset(KeysetWriteError::Registry(err));
        let source = |err| ApprovalError::Source(SourceWriteError::Registry(err));
        let name_taken = || RegistryError::AlreadyExists {
            constraint: "trust_source_tenant_id_name_key",
        };
        let id_taken = || RegistryError::AlreadyExists {
            constraint: "trust_keyset_version_pkey",
        };
        for (approval, direct, expected) in [
            (
                seen(from_approval(&keyset(RegistryError::StaleRevision))),
                seen(from_keyset_write(&KeysetWriteError::Registry(
                    RegistryError::StaleRevision,
                ))),
                STALE,
            ),
            (
                seen(from_approval(&keyset(id_taken()))),
                seen(from_keyset_write(&KeysetWriteError::Registry(id_taken()))),
                CONFLICT,
            ),
            (
                seen(from_approval(&source(RegistryError::StaleRevision))),
                seen(from_source_write(&SourceWriteError::Registry(
                    RegistryError::StaleRevision,
                ))),
                STALE,
            ),
            (
                seen(from_approval(&source(name_taken()))),
                seen(from_source_write(&SourceWriteError::Registry(name_taken()))),
                CONFLICT,
            ),
        ] {
            assert_eq!(approval, NOT_APPROVABLE);
            assert_eq!(direct, expected);
        }
        assert_eq!(
            seen(from_approval(&ApprovalError::Keyset(
                KeysetWriteError::Overlap(overlap())
            ))),
            NOT_APPROVABLE
        );
        assert_eq!(
            seen(from_keyset_write(&KeysetWriteError::Overlap(overlap()))),
            CONFLICT
        );
        assert_eq!(
            seen(from_approval(&ApprovalError::Keyset(
                KeysetWriteError::TooManyEnabledVersions
            ))),
            NOT_APPROVABLE
        );
        assert_eq!(
            seen(from_keyset_write(&KeysetWriteError::TooManyEnabledVersions)),
            CONFLICT
        );
        // A source plan's foreign key never applies: 409 `not_approvable` at
        // the approve, `conflict` as a direct write. The egress refusals
        // stay `conflict` at the approve, an instance-level entry change
        // fixes them.
        let foreign_key = || RegistryError::Invariant {
            kind: InvariantKind::ForeignKey,
            constraint: None,
        };
        assert_eq!(seen(from_approval(&source(foreign_key()))), NOT_APPROVABLE);
        assert_eq!(
            seen(from_source_write(
                &SourceWriteError::Registry(foreign_key())
            )),
            CONFLICT
        );
        let entry_enabled = || RegistryError::Invariant {
            kind: InvariantKind::EgressEntryEnabled,
            constraint: None,
        };
        assert_eq!(seen(from_approval(&source(entry_enabled()))), CONFLICT);
        assert_eq!(
            seen(from_approval(&ApprovalError::Source(
                SourceWriteError::EgressNotAllowed {
                    member: "discovery_url"
                }
            ))),
            CONFLICT
        );
        assert_eq!(seen(from_approval(&ApprovalError::StaleRevision)), STALE);
        assert_eq!(
            seen(from_approval(&ApprovalError::Registry(
                RegistryError::StaleRevision
            ))),
            STALE
        );
        for code in ["40001", "40P01"] {
            assert_eq!(seen(from_approval(&keyset(database(code, None)))), RETRY);
            assert_eq!(seen(from_approval(&source(database(code, None)))), RETRY);
        }
        // The direct writes keep their 400 for the same errors.
        let check_kind = |kind| RegistryError::Invariant {
            kind,
            constraint: None,
        };
        for kind in [InvariantKind::Check, InvariantKind::NotNull] {
            assert_eq!(seen(from_registry(&check_kind(kind))), INVALID);
            assert_eq!(
                seen(from_keyset_write(&KeysetWriteError::Registry(check_kind(
                    kind
                )))),
                INVALID
            );
            assert_eq!(
                seen(from_source_write(&SourceWriteError::Registry(check_kind(
                    kind
                )))),
                INVALID
            );
        }
        assert_eq!(
            seen(from_keyset_write(&KeysetWriteError::Upload(
                JwkSetError::NoKeys
            ))),
            INVALID
        );
        assert_eq!(
            seen(from_source_write(&SourceWriteError::InvalidDestination {
                member: "discovery_url"
            })),
            INVALID
        );
        // An algorithm name: 400 at the request, 409 at the approval of a
        // stored plan.
        let unknown = || SourceWriteError::AlgorithmName {
            member: "algorithms",
            reason: AlgorithmNameReason::Unknown,
        };
        assert_eq!(seen(from_source_write(&unknown())), INVALID);
        assert_eq!(
            seen(from_approval(&ApprovalError::Source(unknown()))),
            NOT_APPROVABLE
        );
    }

    #[test]
    fn the_operation_read_table() {
        let mut rows = vec![
            (OperationReadError::Unauthenticated, UNAUTHENTICATED),
            (OperationReadError::Unauthorized, FORBIDDEN),
            (OperationReadError::NotFound, NOT_FOUND),
            (OperationReadError::PlanIntegrity, SERVER),
        ];
        rows.extend(
            registry_rows()
                .into_iter()
                .map(|(err, expected)| (OperationReadError::Registry(err), expected)),
        );
        check(from_operation_read, rows, 5);
        // The credential's 401 is the missing peer's, byte for byte.
        assert_eq!(
            from_operation_read(&OperationReadError::Unauthenticated),
            AdminHttpError::UNAUTHENTICATED
        );
    }

    /// Every code has its one status, and the codes are distinct.
    #[test]
    fn the_codes() {
        let table = [
            (ErrorCode::Unauthenticated, UNAUTHENTICATED),
            (ErrorCode::Forbidden, FORBIDDEN),
            (ErrorCode::NotFound, NOT_FOUND),
            (ErrorCode::InvalidRequest, INVALID),
            (ErrorCode::StaleRevision, STALE),
            (ErrorCode::Conflict, CONFLICT),
            (ErrorCode::NotApprovable, NOT_APPROVABLE),
            (ErrorCode::TenantDisabled, TENANT_DISABLED),
            (ErrorCode::WideningNotAcknowledged, WIDENING),
            (ErrorCode::ServerError, SERVER),
            (ErrorCode::AuthUnavailable, UNAVAILABLE),
        ];
        assert_eq!(table.map(|(code, _)| code), ErrorCode::ALL);
        for (code, expected) in table {
            assert_eq!(seen(AdminHttpError::of(code)), expected);
        }
        let names: BTreeSet<_> = ErrorCode::ALL.iter().map(|code| code.as_str()).collect();
        assert_eq!(names.len(), ErrorCode::ALL.len());
        assert_eq!(seen(AdminHttpError::UNAUTHENTICATED), UNAUTHENTICATED);
        assert_eq!(seen(AdminHttpError::NOT_FOUND), NOT_FOUND);
        assert_eq!(seen(AdminHttpError::INVALID_REQUEST), INVALID);
        assert_eq!(seen(AdminHttpError::AUTH_UNAVAILABLE), UNAVAILABLE);
    }

    /// Every not-found of every family is one response, byte for byte.
    #[test]
    fn not_found_is_one_value_everywhere() {
        let all = [
            from_registry(&RegistryError::NotFound),
            from_approval(&ApprovalError::NotFound),
            from_approval(&ApprovalError::Registry(RegistryError::NotFound)),
            from_admin_write(&AdminWriteError::Registry(RegistryError::NotFound)),
            from_operation_read(&OperationReadError::NotFound),
            from_operation_read(&OperationReadError::Registry(RegistryError::NotFound)),
            from_keyset_write(&KeysetWriteError::Registry(RegistryError::NotFound)),
            from_source_write(&SourceWriteError::Registry(RegistryError::NotFound)),
        ];
        for err in all {
            assert_eq!(err, AdminHttpError::NOT_FOUND);
        }
    }

    /// The response: the status, the JSON body with the code only, and
    /// `Retry-After` exactly on a retryable 503. No value of the error (an
    /// ID, a constraint name, a member name) reaches it.
    #[tokio::test]
    async fn the_response_carries_the_code_only() {
        let cases = [
            (
                from_registry(&RegistryError::UnreadableTimestamp {
                    table: "tenant",
                    column: "created_at",
                    id: "ten_secret_marker".into(),
                }),
                "{\"error\":\"server_error\"}",
                None,
            ),
            (
                from_source_write(&SourceWriteError::EgressNotAllowed {
                    member: "discovery_url",
                }),
                "{\"error\":\"conflict\"}",
                None,
            ),
            (
                from_registry(&RegistryError::Retry(other())),
                "{\"error\":\"auth_unavailable\"}",
                Some("1"),
            ),
            (
                from_registry(&database("57014", None)),
                "{\"error\":\"auth_unavailable\"}",
                Some("1"),
            ),
            (
                from_registry(&database("23505", Some("ten_secret_marker_key"))),
                "{\"error\":\"server_error\"}",
                None,
            ),
            (
                from_registry(&RegistryError::Other(other())),
                "{\"error\":\"auth_unavailable\"}",
                None,
            ),
            (
                AdminHttpError::UNAUTHENTICATED,
                "{\"error\":\"unauthenticated\"}",
                None,
            ),
        ];
        for (err, body, retry_after) in cases {
            let response = err.into_response();
            assert_eq!(response.status(), err.status());
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
            assert_eq!(
                response
                    .headers()
                    .get(header::RETRY_AFTER)
                    .map(|value| value.to_str().unwrap()),
                retry_after
            );
            let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
            assert_eq!(bytes, body.as_bytes());
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json.as_object().unwrap().len(), 1);
        }
    }

    #[test]
    fn the_from_impls_are_the_functions() {
        assert_eq!(
            AdminHttpError::from(&AdminWriteError::TenantDisabled),
            from_admin_write(&AdminWriteError::TenantDisabled)
        );
        assert_eq!(
            AdminHttpError::from(&IdError::SourceFailed).code(),
            ErrorCode::ServerError
        );
        assert_eq!(
            AdminHttpError::from(&IdentityError::Empty).code(),
            ErrorCode::InvalidRequest
        );
        assert_eq!(
            AdminHttpError::from(&RegistryError::StaleRevision).code(),
            ErrorCode::StaleRevision
        );
        assert_eq!(
            AdminHttpError::from(&KeysetWriteError::ValidationBusy).retry_after(),
            Some(1)
        );
        assert_eq!(
            AdminHttpError::from(&SourceWriteError::Unauthorized).code(),
            ErrorCode::Forbidden
        );
        assert_eq!(
            AdminHttpError::from(&ApprovalError::SelfApproval).code(),
            ErrorCode::Forbidden
        );
        assert_eq!(
            AdminHttpError::from(&OperationReadError::PlanIntegrity).code(),
            ErrorCode::ServerError
        );
    }
}
