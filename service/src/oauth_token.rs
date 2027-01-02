//! The shapes of `POST /oauth/token` for the workload exchange (M2 WP6,
//! part 6a; tasks T21.1, T21.2; public-api §2.1, API-010 to API-018;
//! errors-retry §3, ERR-020, ERR-024, ERR-051; ADR-015 items 1, 3, 8 to 10;
//! the M2 decision record, OQ-ERR-7): the strict parser of the request
//! ([`parse_exchange_request`]), the error answers ([`TokenError`]) and the
//! success answer ([`TokenResponse`]). Pure: it reads nothing, writes
//! nothing and serves nothing; the route is [`crate::token_route`].
//!
//! # The check order (ERR-024)
//!
//! 1. A request carrying `resource`, in its body or its query, under any
//!    spelling that decodes to that name, with any value or none, repeated
//!    or not, is `invalid_target` ([`ShapeError::Resource`]). A body that is
//!    not form-encoded at all ([`ShapeError::ContentType`]) or over
//!    [`MAX_BODY_BYTES`] ([`ShapeError::BodyTooLarge`]) cannot be read for
//!    parameters, so only the query's `resource` is found then. ERR-024 is
//!    for the workload profiles: a body naming one `grant_type` of neither
//!    is `unsupported_grant_type`, `resource` or not.
//! 2. Any other fault of the request's shape is `invalid_request`, except
//!    a `grant_type` of neither profile, `unsupported_grant_type`: without
//!    `resource` it is decided once the body is read as distinct,
//!    well-formed parameters, and before the parameters of the profile are
//!    checked (see [`parse_exchange_request`] for the order within this
//!    step).
//!
//! The parser covers these two steps; what follows needs the store, and is
//! its caller's:
//!
//! 3. Every source, grant (selection or validation), binding or proof
//!    failure is the one `invalid_grant` ([`TokenError::InvalidGrant`]),
//!    which names nothing (ERR-020).
//! 4. Only then: an audience that does not exist, is not assigned to the
//!    tenant or is not in the grant's set is `invalid_target`, the same in
//!    the three cases, and a scope error `invalid_scope`.
//!    [`TokenError::for_refusal`] maps the core decision's refusals so.
//!
//! A store, a JWKS endpoint or a TokenReview that cannot answer (a
//! transport error, a time-out, a 5xx or 429 reply) at any of steps 3 and 4
//! is 503 `temporarily_unavailable` with a bounded `Retry-After`
//! ([`TokenError::TemporarilyUnavailable`], [`RetryAfter`]); a verifier's
//! only once the source and grant are found, enabled and belong together. A
//! suppressed key refetch is `invalid_grant`, not 503. The per-proof-digest
//! limit of reusable re-exchange (T21.2; ADR-016 item 5) is 429
//! `rate_limited` ([`TokenError::RateLimited`]), for an exchange that would
//! otherwise succeed (ERR-013).
//!
//! # Answers
//!
//! Every answer, an error or a success, is `application/json` with
//! `Cache-Control: no-store` (ERR-051) and `Pragma: no-cache` (RFC 6749
//! §5.1). An error's body is `{"error":"<code>"}` and nothing else: no
//! `error_description`, no `error_uri`, no source or grant. All are 400
//! but the 503 and the 429, which carry `Retry-After`.
//!
//! # Readings of the request's shape
//!
//! Recorded in public-api §2.1:
//!
//! - The parameters a profile takes are exactly those of public-api §2.1
//!   and API-010, with `requested_token_type` optional; any other, a client
//!   credential included, is `invalid_request`, not ignored (RFC 6749 §3.2
//!   would ignore it). The other profile's proof parameter and its type are
//!   a profile mismatch.
//! - A parameter with an empty value is present: an empty required one is
//!   missing, an empty rejected one is still rejected, an empty
//!   `requested_token_type` is unsupported, and an empty `scope` is the
//!   explicit empty scope (`invalid_scope` at step 4, not here). RFC 6749
//!   §3.2 would treat it as omitted.
//! - `scope` is split on each space as it is: its tokens are checked with
//!   the scopes at step 4 (IR-066), so a malformed scope token is
//!   `invalid_scope`. A `scope` that is not a readable form value, or that
//!   makes the body too large, is `invalid_request` like any other.
//! - Sizes: the proof at most [`MAX_PROOF_BYTES`] (the JWS parser's bound),
//!   each selector 1 to [`MAX_SELECTOR_BYTES`] bytes without NUL (the ID
//!   columns' bound; PostgreSQL holds no NUL), the audience 1 to
//!   [`MAX_AUDIENCE_BYTES`] bytes of `0x21` to `0x7E` (IR-070). Outside
//!   them the request is malformed, `invalid_request`, before any lookup.
//!   `scope` has no bound of its own beyond the body's.
//! - The body: the `Content-Type` is one header,
//!   `application/x-www-form-urlencoded`, its only parameter, if any,
//!   `charset=utf-8`; empty parameters (a trailing `;`) are skipped. Its
//!   raw bytes are `0x21` to `0x7E`; pairs are split
//!   on `&` and each holds a `=`, no pair is empty, `%` is followed by two
//!   hex digits, `+` is a space, and every decoded name and value is UTF-8.
//!   A name appears once, whatever its values.
//! - A query on the request target and an `Authorization` header (client
//!   authentication, which the workload profiles do not take) are
//!   `invalid_request`.
//! - The core's `Constraints` refusal (the grant's constraints cannot be
//!   issued for the audience) is `invalid_target`: it is decided after the
//!   audience and the scope, so `invalid_grant` would break the order of
//!   ERR-024.

use std::{collections::BTreeMap, fmt, time::Duration};

use axum::{
    Json,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use skyoauth_core::{
    exchange::{self, Refusal},
    issuance::ExchangeMode,
    opaque::{Opaque, ScopeToken},
    scope::ScopeRequest,
};

use crate::{jwk::base64url, policy::is_scope_token};

/// The `grant_type` of the direct profile (RFC 8693).
pub const GRANT_TYPE_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// The `grant_type` of the private service-delegation profile: a SkyOAuth
/// extension, not RFC 8693 two-token delegation and not registered with
/// IANA (API-018).
pub const GRANT_TYPE_SERVICE_DELEGATION: &str =
    "urn:skyoauth:params:oauth:grant-type:service-delegation";

/// The one proof type both profiles take.
pub const TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

/// The one `requested_token_type`, and every answer's `issued_token_type`.
pub const TOKEN_TYPE_ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";

/// The form's media type.
pub const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";

/// The longest body read for parameters: the public listener's bound.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// The longest proof: the JWS parser's bound.
pub const MAX_PROOF_BYTES: usize = crate::jws::MAX_TOKEN_BYTES;

/// The longest `skyoauth_trust_source` or `skyoauth_grant_id`: the bound
/// of every ID column.
pub const MAX_SELECTOR_BYTES: usize = 255;

/// The longest `audience` (IR-070).
pub const MAX_AUDIENCE_BYTES: usize = 2048;

/// The longest `expires_in`, and the access token's longest lifetime.
pub const MAX_EXPIRES_IN_SECONDS: u32 = 300;

const GRANT_TYPE: &str = "grant_type";
const SUBJECT_TOKEN: &str = "subject_token";
const SUBJECT_TOKEN_TYPE: &str = "subject_token_type";
const ACTOR_TOKEN: &str = "actor_token";
const ACTOR_TOKEN_TYPE: &str = "actor_token_type";
const TRUST_SOURCE: &str = "skyoauth_trust_source";
const GRANT_ID: &str = "skyoauth_grant_id";
const AUDIENCE: &str = "audience";
const SCOPE: &str = "scope";
const REQUESTED_TOKEN_TYPE: &str = "requested_token_type";
const RESOURCE: &str = "resource";

/// The profile a request names by its `grant_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// RFC 8693 direct exchange: the proof is `subject_token`; the token's
    /// `sub` is the verified workload.
    Direct,
    /// The private service delegation: the proof is `actor_token`; the
    /// token's `sub` is the grant's service and `act.sub` the workload.
    Delegation,
}

impl Profile {
    /// The profile's `grant_type`.
    pub const fn grant_type(self) -> &'static str {
        match self {
            Self::Direct => GRANT_TYPE_TOKEN_EXCHANGE,
            Self::Delegation => GRANT_TYPE_SERVICE_DELEGATION,
        }
    }

    /// The core's mode of the profile.
    pub const fn mode(self) -> ExchangeMode {
        match self {
            Self::Direct => ExchangeMode::Direct,
            Self::Delegation => ExchangeMode::Delegation,
        }
    }

    /// The parameter that carries the proof, and the one of its type.
    const fn proof_parameters(self) -> (&'static str, &'static str) {
        match self {
            Self::Direct => (SUBJECT_TOKEN, SUBJECT_TOKEN_TYPE),
            Self::Delegation => (ACTOR_TOKEN, ACTOR_TOKEN_TYPE),
        }
    }

    /// The other profile's proof parameters, which this one rejects.
    const fn rejected_parameters(self) -> (&'static str, &'static str) {
        match self {
            Self::Direct => (ACTOR_TOKEN, ACTOR_TOKEN_TYPE),
            Self::Delegation => (SUBJECT_TOKEN, SUBJECT_TOKEN_TYPE),
        }
    }
}

/// The request's `scope`, as sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestedScope {
    /// No `scope` parameter: the grant's explicit defaults apply, if any.
    Omitted,
    /// The `scope` value split on each space, in request order, repeats
    /// and empty tokens included; empty for an empty value. Not checked:
    /// a malformed token is `invalid_scope` at step 4.
    Explicit(Vec<String>),
}

/// A parsed exchange request: every parameter is present once, the profile
/// is known and the values are within their bounds. Nothing in it has
/// been looked up or verified: the selectors are untrusted candidates and
/// the proof is unverified. `Debug` does not print the proof.
#[derive(Clone, PartialEq, Eq)]
pub struct ExchangeRequest {
    profile: Profile,
    proof: String,
    trust_source: String,
    grant_id: String,
    audience: String,
    scope: RequestedScope,
}

impl ExchangeRequest {
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// The JWT of `subject_token` (direct) or `actor_token` (delegation),
    /// to verify at the selected source only.
    pub fn proof(&self) -> &str {
        &self.proof
    }

    /// `skyoauth_trust_source`.
    pub fn trust_source(&self) -> &str {
        &self.trust_source
    }

    /// `skyoauth_grant_id`.
    pub fn grant_id(&self) -> &str {
        &self.grant_id
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    pub fn scope(&self) -> &RequestedScope {
        &self.scope
    }

    /// The request as the core's decision takes it.
    pub fn to_core(&self) -> exchange::ExchangeRequest {
        let bytes = |text: &str| text.as_bytes().to_vec();
        exchange::ExchangeRequest {
            mode: self.profile.mode(),
            source: Opaque::new(bytes(&self.trust_source)),
            grant: Opaque::new(bytes(&self.grant_id)),
            audience: Opaque::new(bytes(&self.audience)),
            scope: match &self.scope {
                RequestedScope::Omitted => ScopeRequest::Omitted,
                RequestedScope::Explicit(tokens) => ScopeRequest::Explicit(
                    tokens
                        .iter()
                        .map(|token| Opaque::new(bytes(token)))
                        .collect(),
                ),
            },
        }
    }
}

impl fmt::Debug for ExchangeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExchangeRequest")
            .field("profile", &self.profile)
            .field("proof", &"<redacted>")
            .field("trust_source", &self.trust_source)
            .field("grant_id", &self.grant_id)
            .field("audience", &self.audience)
            .field("scope", &self.scope)
            .finish()
    }
}

/// Why a request's shape was refused, for logs; [`ShapeError::error`] is
/// what the wire says. No variant holds a value of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapeError {
    /// The request carries `resource`: `invalid_target`.
    Resource,
    /// Not one `Content-Type` of the form's media type, with no parameter
    /// but `charset=utf-8`.
    ContentType,
    /// The body is over [`MAX_BODY_BYTES`].
    BodyTooLarge,
    /// The request target has a query.
    Query,
    /// The request carries an `Authorization` header.
    ClientAuthentication,
    /// A raw byte outside `0x21` to `0x7E`, an empty pair or a pair
    /// without `=`.
    Syntax,
    /// A `%` not followed by two hex digits, or a name or value that does
    /// not decode to UTF-8.
    Encoding,
    /// A parameter appears more than once.
    Duplicate,
    /// `grant_type` names neither profile: `unsupported_grant_type`.
    UnsupportedGrantType,
    /// A parameter neither profile takes.
    UnknownParameter,
    /// The other profile's proof parameter or its type: a profile
    /// mismatch.
    ProfileMismatch,
    /// A required parameter is absent or empty.
    Missing,
    /// The proof's type is not [`TOKEN_TYPE_JWT`].
    ProofType,
    /// `requested_token_type` is present and not
    /// [`TOKEN_TYPE_ACCESS_TOKEN`].
    RequestedTokenType,
    /// The proof is over [`MAX_PROOF_BYTES`].
    ProofTooLarge,
    /// A selector is over [`MAX_SELECTOR_BYTES`] or holds a NUL.
    Selector,
    /// The audience is over [`MAX_AUDIENCE_BYTES`] or holds a byte outside
    /// `0x21` to `0x7E`.
    Audience,
}

impl ShapeError {
    /// The answer.
    pub const fn error(self) -> TokenError {
        match self {
            Self::Resource => TokenError::InvalidTarget,
            Self::UnsupportedGrantType => TokenError::UnsupportedGrantType,
            _ => TokenError::InvalidRequest,
        }
    }
}

impl fmt::Display for ShapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Resource => "the request carries resource",
            Self::ContentType => "the request is not form-encoded",
            Self::BodyTooLarge => "the request body is too large",
            Self::Query => "the request target has a query",
            Self::ClientAuthentication => "the request carries client authentication",
            Self::Syntax => "the request body is not a form",
            Self::Encoding => "a parameter is not percent-encoded UTF-8",
            Self::Duplicate => "a parameter is repeated",
            Self::UnsupportedGrantType => "the grant type is not supported",
            Self::UnknownParameter => "a parameter is not supported",
            Self::ProfileMismatch => "a parameter is of the other profile",
            Self::Missing => "a required parameter is missing",
            Self::ProofType => "the proof's token type is not supported",
            Self::RequestedTokenType => "the requested token type is not supported",
            Self::ProofTooLarge => "the proof is too large",
            Self::Selector => "a selector is malformed",
            Self::Audience => "the audience is malformed",
        })
    }
}

impl std::error::Error for ShapeError {}

impl From<ShapeError> for TokenError {
    fn from(err: ShapeError) -> Self {
        err.error()
    }
}

/// Parses an exchange request from its headers, the query of its target
/// (`None` without one) and its body, read whole.
///
/// # Errors
///
/// The first fault, in this order: `resource` in the query, when the body
/// cannot be read for parameters; the `Content-Type`
/// ([`ShapeError::ContentType`]) and the body's size; `resource` anywhere
/// ([`ShapeError::UnsupportedGrantType`] instead when the body names one
/// `grant_type` of neither profile); a query; an `Authorization` header;
/// the body's syntax, encoding and repeats; a
/// missing `grant_type` ([`ShapeError::Missing`]) or one of no profile
/// ([`ShapeError::UnsupportedGrantType`]); then the profile's parameters:
/// one it does not take, a missing one, the proof's type, the requested
/// token type, and the bounds of the proof, the selectors and the audience.
pub fn parse_exchange_request(
    headers: &HeaderMap,
    query: Option<&str>,
    body: &[u8],
) -> Result<ExchangeRequest, ShapeError> {
    let query_has_resource = query.is_some_and(|query| {
        pairs(query.as_bytes())
            .iter()
            .any(|pair| names_resource(pair))
    });
    let unreadable = if !is_form_content_type(headers) {
        Some(ShapeError::ContentType)
    } else if body.len() > MAX_BODY_BYTES {
        Some(ShapeError::BodyTooLarge)
    } else {
        None
    };
    if let Some(fault) = unreadable {
        return Err(if query_has_resource {
            ShapeError::Resource
        } else {
            fault
        });
    }
    let body_pairs = pairs(body);
    if query_has_resource || body_pairs.iter().any(|pair| names_resource(pair)) {
        return Err(if names_another_grant_type(&body_pairs) {
            ShapeError::UnsupportedGrantType
        } else {
            ShapeError::Resource
        });
    }
    if query.is_some() {
        return Err(ShapeError::Query);
    }
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(ShapeError::ClientAuthentication);
    }
    let mut parameters = read_parameters(body, &body_pairs)?;
    let profile = match parameters.remove(GRANT_TYPE).as_deref() {
        None | Some("") => return Err(ShapeError::Missing),
        Some(GRANT_TYPE_TOKEN_EXCHANGE) => Profile::Direct,
        Some(GRANT_TYPE_SERVICE_DELEGATION) => Profile::Delegation,
        Some(_) => return Err(ShapeError::UnsupportedGrantType),
    };
    let (proof_name, proof_type_name) = profile.proof_parameters();
    let (rejected, rejected_type) = profile.rejected_parameters();
    let taken = [
        proof_name,
        proof_type_name,
        TRUST_SOURCE,
        GRANT_ID,
        AUDIENCE,
        SCOPE,
        REQUESTED_TOKEN_TYPE,
    ];
    for name in parameters.keys() {
        let name = name.as_str();
        if name == rejected || name == rejected_type {
            return Err(ShapeError::ProfileMismatch);
        }
        if !taken.contains(&name) {
            return Err(ShapeError::UnknownParameter);
        }
    }
    let mut required = |name: &str| match parameters.remove(name) {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err(ShapeError::Missing),
    };
    let proof = required(proof_name)?;
    let proof_type = required(proof_type_name)?;
    let trust_source = required(TRUST_SOURCE)?;
    let grant_id = required(GRANT_ID)?;
    let audience = required(AUDIENCE)?;
    if proof_type != TOKEN_TYPE_JWT {
        return Err(ShapeError::ProofType);
    }
    if parameters
        .remove(REQUESTED_TOKEN_TYPE)
        .is_some_and(|requested| requested != TOKEN_TYPE_ACCESS_TOKEN)
    {
        return Err(ShapeError::RequestedTokenType);
    }
    if proof.len() > MAX_PROOF_BYTES {
        return Err(ShapeError::ProofTooLarge);
    }
    if !is_selector(&trust_source) || !is_selector(&grant_id) {
        return Err(ShapeError::Selector);
    }
    if !is_audience(&audience) {
        return Err(ShapeError::Audience);
    }
    let scope = match parameters.remove(SCOPE) {
        None => RequestedScope::Omitted,
        Some(scope) if scope.is_empty() => RequestedScope::Explicit(Vec::new()),
        Some(scope) => RequestedScope::Explicit(scope.split(' ').map(str::to_owned).collect()),
    };
    Ok(ExchangeRequest {
        profile,
        proof,
        trust_source,
        grant_id,
        audience,
        scope,
    })
}

/// Whether the request names exactly one `Content-Type`, whose media type
/// is the form's, compared ASCII case-insensitively, with no parameter but
/// at most one `charset` of `utf-8` (also case-insensitive, optionally
/// quoted).
fn is_form_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    let mut parts = value.split(';');
    let media_type = parts.next().unwrap_or_default().trim();
    if !media_type.eq_ignore_ascii_case(FORM_CONTENT_TYPE) {
        return false;
    }
    let mut charset = false;
    for parameter in parts {
        if parameter.trim().is_empty() {
            continue;
        }
        let Some((name, value)) = parameter.split_once('=') else {
            return false;
        };
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or(value);
        if charset || !name.trim().eq_ignore_ascii_case("charset") {
            return false;
        }
        if !value.eq_ignore_ascii_case("utf-8") {
            return false;
        }
        charset = true;
    }
    true
}

/// The `&`-separated pairs of `form`, as raw bytes; none for an empty
/// form.
fn pairs(form: &[u8]) -> Vec<&[u8]> {
    if form.is_empty() {
        Vec::new()
    } else {
        form.split(|&byte| byte == b'&').collect()
    }
}

/// Whether `pair`'s name, the bytes before its first `=` (all of it
/// without one), decodes to `resource`.
fn names_resource(pair: &[u8]) -> bool {
    let name = pair.split(|&byte| byte == b'=').next().unwrap_or_default();
    decode(name).is_ok_and(|name| name == RESOURCE)
}

/// Whether `pairs` hold exactly one `grant_type`, with a value that reads
/// and is neither profile's.
fn names_another_grant_type(pairs: &[&[u8]]) -> bool {
    let mut values = pairs.iter().filter_map(|pair| {
        let mut parts = pair.splitn(2, |&byte| byte == b'=');
        let name = parts.next().unwrap_or_default();
        decode(name)
            .is_ok_and(|name| name == GRANT_TYPE)
            .then(|| parts.next().unwrap_or_default())
    });
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    decode(value).is_ok_and(|value| {
        !value.is_empty()
            && value != GRANT_TYPE_TOKEN_EXCHANGE
            && value != GRANT_TYPE_SERVICE_DELEGATION
    })
}

/// The parameters of `body`, split into `pairs`, by name.
fn read_parameters(body: &[u8], pairs: &[&[u8]]) -> Result<BTreeMap<String, String>, ShapeError> {
    if !body.iter().all(|byte| (0x21..=0x7E).contains(byte)) {
        return Err(ShapeError::Syntax);
    }
    let mut parameters = BTreeMap::new();
    for pair in pairs {
        let Some(at) = pair.iter().position(|&byte| byte == b'=') else {
            return Err(ShapeError::Syntax);
        };
        let (name, value) = (&pair[..at], &pair[at + 1..]);
        if name.is_empty() {
            return Err(ShapeError::Syntax);
        }
        if parameters.insert(decode(name)?, decode(value)?).is_some() {
            return Err(ShapeError::Duplicate);
        }
    }
    Ok(parameters)
}

/// `raw` with each `+` a space and each `%XX` its byte, as UTF-8.
fn decode(raw: &[u8]) -> Result<String, ShapeError> {
    let hex = |byte: Option<&u8>| byte.and_then(|&byte| char::from(byte).to_digit(16));
    let mut decoded = Vec::with_capacity(raw.len());
    let mut at = 0;
    while let Some(&byte) = raw.get(at) {
        match byte {
            b'+' => {
                decoded.push(b' ');
                at += 1;
            }
            b'%' => {
                let (Some(high), Some(low)) = (hex(raw.get(at + 1)), hex(raw.get(at + 2))) else {
                    return Err(ShapeError::Encoding);
                };
                // Two hex digits are at most 0xFF.
                decoded.push(u8::try_from(high * 16 + low).map_err(|_| ShapeError::Encoding)?);
                at += 3;
            }
            byte => {
                decoded.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8(decoded).map_err(|_| ShapeError::Encoding)
}

/// Whether `selector` may be a stored ID: within the ID columns' bound and
/// without NUL. Its form is not checked (IR-024).
fn is_selector(selector: &str) -> bool {
    selector.len() <= MAX_SELECTOR_BYTES && !selector.contains('\0')
}

/// Whether `audience` has the form of a registered audience (IR-070).
fn is_audience(audience: &str) -> bool {
    audience.len() <= MAX_AUDIENCE_BYTES
        && audience.bytes().all(|byte| (0x21..=0x7E).contains(&byte))
}

/// A `Retry-After` of 1 to 300 seconds: a client honours one of at most
/// 300 s (ERR-047).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetryAfter(u16);

impl RetryAfter {
    /// The shortest, 1 s.
    pub const MIN: Self = Self(1);
    /// The longest, 300 s.
    pub const MAX: Self = Self(300);

    /// `seconds`, when it is 1 to 300.
    pub const fn from_seconds(seconds: u64) -> Option<Self> {
        if seconds >= Self::MIN.0 as u64 && seconds <= Self::MAX.0 as u64 {
            // At most 300.
            Some(Self(seconds as u16))
        } else {
            None
        }
    }

    /// `wait` in whole seconds, rounded up, and brought into 1 to 300.
    pub fn clamped(wait: Duration) -> Self {
        let seconds = wait
            .as_secs()
            .saturating_add(u64::from(wait.subsec_nanos() > 0));
        Self::from_seconds(seconds.clamp(Self::MIN.0.into(), Self::MAX.0.into()))
            .unwrap_or(Self::MAX)
    }

    pub const fn seconds(self) -> u16 {
        self.0
    }
}

/// An answer of `/oauth/token` other than a token. Each is one `error`
/// value and status, the same whichever check gave it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    /// 400 `invalid_request`: the request's shape (step 2).
    InvalidRequest,
    /// 400 `invalid_target`: `resource` (step 1), or the audience (step 4).
    InvalidTarget,
    /// 400 `unsupported_grant_type` (step 2).
    UnsupportedGrantType,
    /// 400 `invalid_grant`: any source, grant, binding or proof failure
    /// (step 3).
    InvalidGrant,
    /// 400 `invalid_scope` (step 4).
    InvalidScope,
    /// 503 `temporarily_unavailable`, an extension: a store or a verifier
    /// that cannot answer.
    TemporarilyUnavailable(RetryAfter),
    /// 429 `rate_limited`: the re-exchange limit of a proof.
    RateLimited(RetryAfter),
}

impl TokenError {
    /// The body's `error`.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidTarget => "invalid_target",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::InvalidGrant => "invalid_grant",
            Self::InvalidScope => "invalid_scope",
            Self::TemporarilyUnavailable(_) => "temporarily_unavailable",
            Self::RateLimited(_) => "rate_limited",
        }
    }

    pub const fn status(self) -> StatusCode {
        match self {
            Self::TemporarilyUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::BAD_REQUEST,
        }
    }

    pub const fn retry_after(self) -> Option<RetryAfter> {
        match self {
            Self::TemporarilyUnavailable(wait) | Self::RateLimited(wait) => Some(wait),
            _ => None,
        }
    }

    /// The answer to the core decision's refusal; `None` for
    /// `Refusal::Malformed`, input the decision is not defined on, which is
    /// the server's fault and has no shape here.
    pub fn for_refusal(refusal: &Refusal) -> Option<Self> {
        match refusal {
            Refusal::Grant(_) => Some(Self::InvalidGrant),
            Refusal::Target | Refusal::Constraints => Some(Self::InvalidTarget),
            Refusal::Scope => Some(Self::InvalidScope),
            Refusal::Malformed => None,
        }
    }
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for TokenError {}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

/// The headers of every answer.
fn not_stored(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

impl IntoResponse for TokenError {
    fn into_response(self) -> Response {
        let mut response = (self.status(), Json(ErrorBody { error: self.code() })).into_response();
        not_stored(&mut response);
        if let Some(wait) = self.retry_after() {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(wait.seconds()));
        }
        response
    }
}

/// Whether `token` has a compact JWS's form: three nonempty segments of
/// canonical unpadded base64url, joined by dots. Nothing of it is verified.
fn is_compact_jws(token: &str) -> bool {
    let mut segments = 0;
    token.split('.').all(|segment| {
        segments += 1;
        !segment.is_empty() && base64url::decode(segment).is_ok()
    }) && segments == 3
}

/// What [`TokenResponse::new`] refuses: an access token that is not of a
/// compact JWS's form, an `expires_in` outside 1 to 300, or a scope list
/// that is empty, not sorted byte-wise without repeats, or holds a token
/// outside the `scope-token` grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTokenResponse;

impl fmt::Display for InvalidTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the token response is not well-formed")
    }
}

impl std::error::Error for InvalidTokenResponse {}

/// The success answer (API-017): 200 with `access_token`,
/// `issued_token_type` [`TOKEN_TYPE_ACCESS_TOKEN`], `token_type` `Bearer`,
/// `expires_in` and the explicit `scope`, its canonical string; never a
/// refresh token. `Debug` does not print the token.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenResponse {
    access_token: String,
    expires_in: u32,
    scope: String,
}

impl TokenResponse {
    /// The answer for the signed `access_token`, which expires in
    /// `expires_in` seconds and carries `scopes`, sorted byte-wise without
    /// repeats (the core's resolved scopes).
    ///
    /// # Errors
    ///
    /// [`InvalidTokenResponse`] when an argument is not of that form.
    pub fn new(
        access_token: String,
        expires_in: u32,
        scopes: &[ScopeToken],
    ) -> Result<Self, InvalidTokenResponse> {
        if !is_compact_jws(&access_token) {
            return Err(InvalidTokenResponse);
        }
        if !(1..=MAX_EXPIRES_IN_SECONDS).contains(&expires_in) {
            return Err(InvalidTokenResponse);
        }
        let tokens = scopes
            .iter()
            .map(|token| std::str::from_utf8(&token.bytes).map_err(|_| InvalidTokenResponse))
            .collect::<Result<Vec<&str>, _>>()?;
        let canonical = tokens
            .windows(2)
            .all(|pair| pair[0].as_bytes() < pair[1].as_bytes());
        if tokens.is_empty() || !canonical || !tokens.iter().all(|token| is_scope_token(token)) {
            return Err(InvalidTokenResponse);
        }
        Ok(Self {
            access_token,
            expires_in,
            scope: tokens.join(" "),
        })
    }

    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    pub fn expires_in(&self) -> u32 {
        self.expires_in
    }

    /// The canonical scope string: the tokens joined by one space.
    pub fn scope(&self) -> &str {
        &self.scope
    }
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"<redacted>")
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish()
    }
}

#[derive(Serialize)]
struct SuccessBody<'a> {
    access_token: &'a str,
    issued_token_type: &'static str,
    token_type: &'static str,
    expires_in: u32,
    scope: &'a str,
}

impl IntoResponse for TokenResponse {
    fn into_response(self) -> Response {
        let mut response = Json(SuccessBody {
            access_token: &self.access_token,
            issued_token_type: TOKEN_TYPE_ACCESS_TOKEN,
            token_type: "Bearer",
            expires_in: self.expires_in,
            scope: &self.scope,
        })
        .into_response();
        not_stored(&mut response);
        response
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;
    use skyoauth_core::exchange::GrantRefusal;

    use super::*;

    const PROOF: &str = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ3In0.c2ln";

    fn form_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(FORM_CONTENT_TYPE),
        );
        headers
    }

    /// `pairs` as a body, each name and value percent-encoded where the
    /// form needs it.
    fn body(pairs: &[(&str, &str)]) -> Vec<u8> {
        let encode = |text: &str| {
            text.bytes()
                .map(|byte| match byte {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'*' => {
                        char::from(byte).to_string()
                    }
                    b' ' => "+".to_owned(),
                    byte => format!("%{byte:02X}"),
                })
                .collect::<String>()
        };
        pairs
            .iter()
            .map(|(name, value)| format!("{}={}", encode(name), encode(value)))
            .collect::<Vec<_>>()
            .join("&")
            .into_bytes()
    }

    fn direct() -> Vec<(&'static str, &'static str)> {
        vec![
            (GRANT_TYPE, GRANT_TYPE_TOKEN_EXCHANGE),
            (SUBJECT_TOKEN, PROOF),
            (SUBJECT_TOKEN_TYPE, TOKEN_TYPE_JWT),
            (TRUST_SOURCE, "trs_0123456789abcdefghjkmnpqrs"),
            (GRANT_ID, "grt_0123456789abcdefghjkmnpqrs"),
            (AUDIENCE, "control-plane-api"),
            (SCOPE, "deployments.create workflows.read"),
        ]
    }

    fn delegation() -> Vec<(&'static str, &'static str)> {
        vec![
            (GRANT_TYPE, GRANT_TYPE_SERVICE_DELEGATION),
            (ACTOR_TOKEN, PROOF),
            (ACTOR_TOKEN_TYPE, TOKEN_TYPE_JWT),
            (TRUST_SOURCE, "trs_0123456789abcdefghjkmnpqrs"),
            (GRANT_ID, "grt_0123456789abcdefghjkmnpqrs"),
            (AUDIENCE, "control-plane-api"),
        ]
    }

    fn parse(pairs: &[(&str, &str)]) -> Result<ExchangeRequest, ShapeError> {
        parse_exchange_request(&form_headers(), None, &body(pairs))
    }

    fn parse_raw(raw: &str) -> Result<ExchangeRequest, ShapeError> {
        parse_exchange_request(&form_headers(), None, raw.as_bytes())
    }

    /// `base` with `name` set to `value`, appended when absent.
    fn with(
        base: &[(&'static str, &'static str)],
        name: &'static str,
        value: &'static str,
    ) -> Vec<(&'static str, &'static str)> {
        let mut pairs: Vec<_> = base.iter().filter(|(n, _)| *n != name).copied().collect();
        pairs.push((name, value));
        pairs
    }

    fn without(
        base: &[(&'static str, &'static str)],
        name: &str,
    ) -> Vec<(&'static str, &'static str)> {
        base.iter().filter(|(n, _)| *n != name).copied().collect()
    }

    #[test]
    fn a_direct_request_parses() {
        let request = parse(&direct()).unwrap();
        assert_eq!(request.profile(), Profile::Direct);
        assert_eq!(request.proof(), PROOF);
        assert_eq!(request.trust_source(), "trs_0123456789abcdefghjkmnpqrs");
        assert_eq!(request.grant_id(), "grt_0123456789abcdefghjkmnpqrs");
        assert_eq!(request.audience(), "control-plane-api");
        assert_eq!(
            request.scope(),
            &RequestedScope::Explicit(vec!["deployments.create".into(), "workflows.read".into()])
        );
        // Order does not matter, nor does an accepted requested type.
        let mut reversed = with(&direct(), REQUESTED_TOKEN_TYPE, TOKEN_TYPE_ACCESS_TOKEN);
        reversed.reverse();
        assert_eq!(parse(&reversed).unwrap(), request);
    }

    #[test]
    fn a_delegation_request_parses() {
        let request = parse(&delegation()).unwrap();
        assert_eq!(request.profile(), Profile::Delegation);
        assert_eq!(request.proof(), PROOF);
        assert_eq!(request.scope(), &RequestedScope::Omitted);
    }

    #[test]
    fn the_scope_is_kept_as_sent() {
        let scope = |value: &'static str| parse(&with(&direct(), SCOPE, value)).unwrap().scope;
        assert_eq!(scope(""), RequestedScope::Explicit(vec![]));
        assert_eq!(
            scope("b a a"),
            RequestedScope::Explicit(vec!["b".into(), "a".into(), "a".into()])
        );
        // Malformed scopes are the scope check's, at step 4.
        assert_eq!(
            scope(" a  b "),
            RequestedScope::Explicit(vec![
                "".into(),
                "a".into(),
                "".into(),
                "b".into(),
                "".into()
            ])
        );
        assert_eq!(
            scope("a\tb\"\u{e9}"),
            RequestedScope::Explicit(vec!["a\tb\"\u{e9}".into()])
        );
        assert_eq!(
            parse(&without(&direct(), SCOPE)).unwrap().scope,
            RequestedScope::Omitted
        );
    }

    #[test]
    fn the_core_request_has_the_same_bytes() {
        let request = parse(&with(&direct(), SCOPE, "b a")).unwrap();
        let core = request.to_core();
        assert!(matches!(core.mode, ExchangeMode::Direct));
        assert_eq!(core.source.bytes, b"trs_0123456789abcdefghjkmnpqrs");
        assert_eq!(core.grant.bytes, b"grt_0123456789abcdefghjkmnpqrs");
        assert_eq!(core.audience.bytes, b"control-plane-api");
        let ScopeRequest::Explicit(tokens) = core.scope else {
            panic!("explicit scope expected");
        };
        let tokens: Vec<&[u8]> = tokens.iter().map(|token| token.bytes.as_slice()).collect();
        assert_eq!(tokens, [b"b".as_slice(), b"a".as_slice()]);
        let core = parse(&delegation()).unwrap().to_core();
        assert!(matches!(core.mode, ExchangeMode::Delegation));
        assert!(matches!(core.scope, ScopeRequest::Omitted));
    }

    #[test]
    fn debug_does_not_print_the_proof() {
        let printed = format!("{:?}", parse(&direct()).unwrap());
        assert!(!printed.contains(PROOF), "{printed}");
        assert!(printed.contains("<redacted>"));
    }

    /// `resource` is `invalid_target` whatever else is wrong with the
    /// request, once its body can be read for parameters.
    #[test]
    fn resource_is_invalid_target_first() {
        let mut cases: Vec<Vec<u8>> = vec![
            body(&with(&direct(), RESOURCE, "https://api.example.com")),
            body(&with(&delegation(), RESOURCE, "")),
            body(&[(RESOURCE, "x")]),
            body(&[(RESOURCE, "x"), (RESOURCE, "y")]),
        ];
        for raw in [
            "resource",
            "resource&resource",
            "%72esource=x",
            "resource=%zz",
            "resource=%FF",
            "grant_type=a&grant_type=b&resource=x",
            "grant_type=&resource=x",
            "grant_type=%zz&resource=x",
            "grant_type&resource=x",
            "foo=1&&resource= x",
            "client_id=1&resource=x&scope=",
        ] {
            cases.push(raw.as_bytes().to_vec());
        }
        for case in cases {
            let refused = parse_exchange_request(&form_headers(), None, &case).unwrap_err();
            assert_eq!(
                refused,
                ShapeError::Resource,
                "{}",
                String::from_utf8_lossy(&case)
            );
            assert_eq!(refused.error(), TokenError::InvalidTarget);
        }
        // In the query too, and before the client authentication.
        let mut headers = form_headers();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic eDp5"),
        );
        for query in ["resource=x", "a=1&resource"] {
            assert_eq!(
                parse_exchange_request(&headers, Some(query), &body(&direct())),
                Err(ShapeError::Resource)
            );
        }
        // In the query of a request whose body cannot be read.
        let mut json = HeaderMap::new();
        json.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert_eq!(
            parse_exchange_request(&json, Some("resource=x"), b"{}"),
            Err(ShapeError::Resource)
        );
        assert_eq!(
            parse_exchange_request(
                &form_headers(),
                Some("resource=x"),
                &vec![b'a'; MAX_BODY_BYTES + 1]
            ),
            Err(ShapeError::Resource)
        );
        // Not a name that only resembles it.
        for raw in ["Resource=x", "resources=x", "resource%00=x", "x=resource"] {
            assert_ne!(parse_raw(raw), Err(ShapeError::Resource), "{raw}");
        }
    }

    /// ERR-024's `resource` rule is the workload profiles': another grant
    /// type is unsupported, `resource` or not.
    #[test]
    fn another_grant_type_with_resource_is_unsupported() {
        let other = body(&with(&direct(), GRANT_TYPE, "authorization_code"));
        let with_resource: Vec<u8> = other
            .iter()
            .copied()
            .chain(b"&resource=x".iter().copied())
            .collect();
        for (query, body) in [(None, &with_resource), (Some("resource=x"), &other)] {
            assert_eq!(
                parse_exchange_request(&form_headers(), query, body),
                Err(ShapeError::UnsupportedGrantType)
            );
        }
    }

    #[test]
    fn the_content_type_is_the_forms_alone() {
        for accepted in [
            "application/x-www-form-urlencoded",
            "Application/X-WWW-Form-Urlencoded",
            "application/x-www-form-urlencoded; charset=utf-8",
            "application/x-www-form-urlencoded;charset=UTF-8",
            "application/x-www-form-urlencoded ; charset=\"utf-8\"",
            "application/x-www-form-urlencoded;",
            "application/x-www-form-urlencoded; charset=utf-8; ",
            "application/x-www-form-urlencoded;;charset=utf-8",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(accepted));
            assert!(
                parse_exchange_request(&headers, None, &body(&direct())).is_ok(),
                "{accepted}"
            );
        }
        for refused in [
            "application/json",
            "multipart/form-data",
            "application/x-www-form-urlencodedx",
            "application/x-www-form-urlencoded; charset=iso-8859-1",
            "application/x-www-form-urlencoded; charset=utf-8; charset=utf-8",
            "application/x-www-form-urlencoded; boundary=x",
            "application/x-www-form-urlencoded; charset",
            "application/x-www-form-urlencoded, text/plain",
            "",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(refused));
            // Before `resource` is looked for: the body is no form.
            let mut pairs = direct();
            pairs.push((RESOURCE, "x"));
            assert_eq!(
                parse_exchange_request(&headers, None, &body(&pairs)),
                Err(ShapeError::ContentType),
                "{refused}"
            );
        }
        assert_eq!(
            parse_exchange_request(&HeaderMap::new(), None, &body(&direct())),
            Err(ShapeError::ContentType)
        );
        let mut twice = form_headers();
        twice.append(
            header::CONTENT_TYPE,
            HeaderValue::from_static(FORM_CONTENT_TYPE),
        );
        assert_eq!(
            parse_exchange_request(&twice, None, &body(&direct())),
            Err(ShapeError::ContentType)
        );
        let mut opaque = HeaderMap::new();
        opaque.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        assert_eq!(
            parse_exchange_request(&opaque, None, &body(&direct())),
            Err(ShapeError::ContentType)
        );
    }

    #[test]
    fn the_body_is_bounded() {
        let mut long = body(&direct());
        long.extend(b"&x=");
        long.resize(MAX_BODY_BYTES + 1, b'a');
        assert_eq!(
            parse_exchange_request(&form_headers(), None, &long),
            Err(ShapeError::BodyTooLarge)
        );
        long.truncate(MAX_BODY_BYTES);
        // At the bound it is read: `x` is no parameter of a profile.
        assert_eq!(
            parse_exchange_request(&form_headers(), None, &long),
            Err(ShapeError::UnknownParameter)
        );
    }

    #[test]
    fn a_query_or_client_authentication_is_refused() {
        for query in ["", "a=1", "grant_type=x"] {
            assert_eq!(
                parse_exchange_request(&form_headers(), Some(query), &body(&direct())),
                Err(ShapeError::Query),
                "{query}"
            );
        }
        let mut headers = form_headers();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic eDp5"),
        );
        let refused = parse_exchange_request(&headers, None, &body(&direct())).unwrap_err();
        assert_eq!(refused, ShapeError::ClientAuthentication);
        assert_eq!(refused.error(), TokenError::InvalidRequest);
    }

    #[test]
    fn the_body_must_be_a_strict_form() {
        let valid = String::from_utf8(body(&direct())).unwrap();
        for (raw, fault) in [
            (format!("{valid}&"), ShapeError::Syntax),
            (format!("&{valid}"), ShapeError::Syntax),
            (valid.replacen('&', "&&", 1), ShapeError::Syntax),
            (format!("{valid}&scope"), ShapeError::Syntax),
            (format!("{valid}&=x"), ShapeError::Syntax),
            (format!("{valid}&x= y"), ShapeError::Syntax),
            (format!("{valid}&x=\ty"), ShapeError::Syntax),
            (format!("{valid}&x=\u{e9}"), ShapeError::Syntax),
            (format!("{valid}&x=%"), ShapeError::Encoding),
            (format!("{valid}&x=%4"), ShapeError::Encoding),
            (format!("{valid}&x=%g0"), ShapeError::Encoding),
            (format!("{valid}&x=%C3"), ShapeError::Encoding),
            (format!("{valid}&%FF=1"), ShapeError::Encoding),
        ] {
            assert_eq!(parse_raw(&raw), Err(fault), "{raw}");
            assert_eq!(fault.error(), TokenError::InvalidRequest);
        }
        assert_eq!(parse_raw(""), Err(ShapeError::Missing));
        // `+` is a space, `%XX` its byte in either case, and `=` may follow
        // the first one in a value.
        let request = parse_raw(&format!(
            "{}&scope=a+b%2fc%2Fd=e",
            String::from_utf8(body(&without(&direct(), SCOPE))).unwrap()
        ))
        .unwrap();
        assert_eq!(
            request.scope(),
            &RequestedScope::Explicit(vec!["a".into(), "b/c/d=e".into()])
        );
    }

    #[test]
    fn every_repeat_is_refused() {
        for (name, value) in direct() {
            let mut pairs = direct();
            pairs.push((name, value));
            assert_eq!(parse(&pairs), Err(ShapeError::Duplicate), "{name}");
        }
        let mut pairs = direct();
        pairs.push((REQUESTED_TOKEN_TYPE, TOKEN_TYPE_ACCESS_TOKEN));
        pairs.push((REQUESTED_TOKEN_TYPE, TOKEN_TYPE_ACCESS_TOKEN));
        assert_eq!(parse(&pairs), Err(ShapeError::Duplicate));
        // A name decoded to another's spelling is that name.
        let raw = format!(
            "{}&%61udience=x",
            String::from_utf8(body(&direct())).unwrap()
        );
        assert_eq!(parse_raw(&raw), Err(ShapeError::Duplicate));
        // Before the grant type is read.
        assert_eq!(
            parse(&[(GRANT_TYPE, "x"), (GRANT_TYPE, "x")]),
            Err(ShapeError::Duplicate)
        );
    }

    #[test]
    fn the_grant_type_selects_the_profile() {
        for missing in [
            without(&direct(), GRANT_TYPE),
            with(&direct(), GRANT_TYPE, ""),
        ] {
            assert_eq!(parse(&missing), Err(ShapeError::Missing));
        }
        for other in [
            "authorization_code",
            "refresh_token",
            "client_credentials",
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "URN:IETF:PARAMS:OAUTH:GRANT-TYPE:TOKEN-EXCHANGE",
            "urn:ietf:params:oauth:grant-type:token-exchange ",
        ] {
            // Before the profile's parameters are checked.
            let mut pairs = with(&direct(), GRANT_TYPE, other);
            pairs.push(("client_id", "x"));
            let refused = parse(&pairs).unwrap_err();
            assert_eq!(refused, ShapeError::UnsupportedGrantType, "{other}");
            assert_eq!(refused.error(), TokenError::UnsupportedGrantType);
        }
    }

    #[test]
    fn a_profile_takes_its_parameters_alone() {
        for (base, name) in [
            (direct(), ACTOR_TOKEN),
            (direct(), ACTOR_TOKEN_TYPE),
            (delegation(), SUBJECT_TOKEN),
            (delegation(), SUBJECT_TOKEN_TYPE),
        ] {
            for value in [PROOF, TOKEN_TYPE_JWT, ""] {
                assert_eq!(
                    parse(&with(&base, name, value)),
                    Err(ShapeError::ProfileMismatch),
                    "{name}={value}"
                );
            }
        }
        for name in [
            "client_id",
            "client_secret",
            "client_assertion",
            "client_assertion_type",
            "skyoauth_refresh_request_id",
            "skyoauth_tenant",
            "skyoauth_mode",
            "refresh_token",
            "code",
            "redirect_uri",
            "code_verifier",
            "sub",
            "subject",
            "target",
            "tenant",
            "mode",
            "Audience",
            "SCOPE",
            "x",
        ] {
            for base in [direct(), delegation()] {
                assert_eq!(
                    parse(&with(&base, name, "")),
                    Err(ShapeError::UnknownParameter),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn every_required_parameter_is_needed() {
        for (base, names) in [
            (
                direct(),
                [
                    SUBJECT_TOKEN,
                    SUBJECT_TOKEN_TYPE,
                    TRUST_SOURCE,
                    GRANT_ID,
                    AUDIENCE,
                ],
            ),
            (
                delegation(),
                [
                    ACTOR_TOKEN,
                    ACTOR_TOKEN_TYPE,
                    TRUST_SOURCE,
                    GRANT_ID,
                    AUDIENCE,
                ],
            ),
        ] {
            for name in names {
                assert_eq!(
                    parse(&without(&base, name)),
                    Err(ShapeError::Missing),
                    "{name}"
                );
                assert_eq!(
                    parse(&with(&base, name, "")),
                    Err(ShapeError::Missing),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn the_token_types_are_exact() {
        for value in [
            "urn:ietf:params:oauth:token-type:id_token",
            "urn:ietf:params:oauth:token-type:access_token",
            "URN:IETF:PARAMS:OAUTH:TOKEN-TYPE:JWT",
            "jwt",
        ] {
            assert_eq!(
                parse(&with(&direct(), SUBJECT_TOKEN_TYPE, value)),
                Err(ShapeError::ProofType)
            );
            assert_eq!(
                parse(&with(&delegation(), ACTOR_TOKEN_TYPE, value)),
                Err(ShapeError::ProofType)
            );
        }
        for value in [
            "",
            TOKEN_TYPE_JWT,
            "urn:ietf:params:oauth:token-type:refresh_token",
            "urn:ietf:params:oauth:token-type:access_token ",
        ] {
            let refused = parse(&with(&direct(), REQUESTED_TOKEN_TYPE, value)).unwrap_err();
            assert_eq!(refused, ShapeError::RequestedTokenType, "{value}");
            assert_eq!(refused.error(), TokenError::InvalidRequest);
        }
    }

    #[test]
    fn values_are_bounded() {
        let at = |name: &'static str, value: String| {
            let value: &'static str = Box::leak(value.into_boxed_str());
            parse(&with(&direct(), name, value))
        };
        assert!(at(SUBJECT_TOKEN, "a".repeat(MAX_PROOF_BYTES)).is_ok());
        assert_eq!(
            at(SUBJECT_TOKEN, "a".repeat(MAX_PROOF_BYTES + 1)),
            Err(ShapeError::ProofTooLarge)
        );
        for selector in [TRUST_SOURCE, GRANT_ID] {
            assert!(at(selector, "s".repeat(MAX_SELECTOR_BYTES)).is_ok());
            // A name is a selector in form: it is not found (step 3).
            assert!(at(selector, "deploy production".into()).is_ok());
            assert_eq!(
                at(selector, "s".repeat(MAX_SELECTOR_BYTES + 1)),
                Err(ShapeError::Selector)
            );
            assert_eq!(at(selector, "a\0b".into()), Err(ShapeError::Selector));
        }
        assert!(at(AUDIENCE, "a".repeat(MAX_AUDIENCE_BYTES)).is_ok());
        assert!(at(AUDIENCE, "!~https://x.example/a?b#c".into()).is_ok());
        for audience in [
            "a".repeat(MAX_AUDIENCE_BYTES + 1),
            "a b".into(),
            "a\tb".into(),
            "a\u{7f}".into(),
            "caf\u{e9}".into(),
        ] {
            assert_eq!(at(AUDIENCE, audience), Err(ShapeError::Audience));
        }
    }

    async fn answer(response: Response) -> (StatusCode, HeaderMap, String) {
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn every_error_is_oauth_shaped_and_not_stored() {
        let wait = RetryAfter::from_seconds(7).unwrap();
        for (error, status, code, retry) in [
            (TokenError::InvalidRequest, 400, "invalid_request", None),
            (TokenError::InvalidTarget, 400, "invalid_target", None),
            (
                TokenError::UnsupportedGrantType,
                400,
                "unsupported_grant_type",
                None,
            ),
            (TokenError::InvalidGrant, 400, "invalid_grant", None),
            (TokenError::InvalidScope, 400, "invalid_scope", None),
            (
                TokenError::TemporarilyUnavailable(wait),
                503,
                "temporarily_unavailable",
                Some("7"),
            ),
            (
                TokenError::RateLimited(RetryAfter::MAX),
                429,
                "rate_limited",
                Some("300"),
            ),
        ] {
            let (got, headers, body) = answer(error.into_response()).await;
            assert_eq!(got.as_u16(), status, "{code}");
            assert_eq!(body, format!("{{\"error\":\"{code}\"}}"));
            assert_eq!(headers[header::CONTENT_TYPE], "application/json");
            assert_eq!(headers[header::CACHE_CONTROL], "no-store");
            assert_eq!(headers[header::PRAGMA], "no-cache");
            assert_eq!(
                headers
                    .get(header::RETRY_AFTER)
                    .map(|value| value.to_str().unwrap()),
                retry,
                "{code}"
            );
            assert_eq!(error.to_string(), code);
        }
    }

    #[test]
    fn retry_after_is_one_to_three_hundred_seconds() {
        assert_eq!(RetryAfter::from_seconds(0), None);
        assert_eq!(RetryAfter::from_seconds(1), Some(RetryAfter::MIN));
        assert_eq!(RetryAfter::from_seconds(300), Some(RetryAfter::MAX));
        assert_eq!(RetryAfter::from_seconds(301), None);
        assert_eq!(RetryAfter::from_seconds(u64::MAX), None);
        let clamped = |wait: Duration| RetryAfter::clamped(wait).seconds();
        assert_eq!(clamped(Duration::ZERO), 1);
        assert_eq!(clamped(Duration::from_millis(1)), 1);
        assert_eq!(clamped(Duration::from_millis(1001)), 2);
        assert_eq!(clamped(Duration::from_secs(300)), 300);
        assert_eq!(clamped(Duration::from_millis(300_001)), 300);
        assert_eq!(clamped(Duration::MAX), 300);
    }

    #[test]
    fn core_refusals_keep_the_order() {
        for grant in [
            GrantRefusal::Source,
            GrantRefusal::Proof,
            GrantRefusal::Binding,
        ] {
            assert_eq!(
                TokenError::for_refusal(&Refusal::Grant(grant)),
                Some(TokenError::InvalidGrant)
            );
        }
        assert_eq!(
            TokenError::for_refusal(&Refusal::Target),
            Some(TokenError::InvalidTarget)
        );
        assert_eq!(
            TokenError::for_refusal(&Refusal::Constraints),
            Some(TokenError::InvalidTarget)
        );
        assert_eq!(
            TokenError::for_refusal(&Refusal::Scope),
            Some(TokenError::InvalidScope)
        );
        assert_eq!(TokenError::for_refusal(&Refusal::Malformed), None);
    }

    fn scopes(tokens: &[&str]) -> Vec<ScopeToken> {
        tokens
            .iter()
            .map(|token| Opaque::new(token.as_bytes().to_vec()))
            .collect()
    }

    #[tokio::test]
    async fn the_success_answer_is_api_017() {
        let response = TokenResponse::new(
            PROOF.into(),
            300,
            &scopes(&["deployments.create", "workflows.read"]),
        )
        .unwrap();
        assert!(!format!("{response:?}").contains(PROOF));
        let (status, headers, body) = answer(response.into_response()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_TYPE], "application/json");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers[header::PRAGMA], "no-cache");
        assert!(!headers.contains_key(header::RETRY_AFTER));
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "access_token": PROOF,
                "issued_token_type": TOKEN_TYPE_ACCESS_TOKEN,
                "token_type": "Bearer",
                "expires_in": 300,
                "scope": "deployments.create workflows.read",
            })
        );
    }

    #[test]
    fn a_malformed_success_is_refused() {
        let good = scopes(&["a"]);
        assert!(TokenResponse::new(PROOF.into(), 1, &good).is_ok());
        for token in [
            "",
            "abc",
            "..",
            "a..b",
            "c2ln.c2ln",
            "c2ln.c2ln.c2ln.c2ln",
            "c2ln.c2ln.",
            "c2ln.c2ln.a",
            "c2ln.c2ln.c2ln=",
            "c2ln.c2ln.c2 n",
            "c2ln.c2ln.c2+n",
            "c2ln.c2ln.c2/n",
            // Not canonical: unused bits of the last character are set.
            "c2ln.c2ln.Zh",
        ] {
            assert_eq!(
                TokenResponse::new(token.into(), 1, &good),
                Err(InvalidTokenResponse),
                "{token}"
            );
        }
        for expires_in in [0, 301, u32::MAX] {
            assert_eq!(
                TokenResponse::new(PROOF.into(), expires_in, &good),
                Err(InvalidTokenResponse)
            );
        }
        for tokens in [
            &[][..],
            &["b", "a"],
            &["a", "a"],
            &["a b"],
            &[""],
            &["a\"b"],
        ] {
            assert_eq!(
                TokenResponse::new(PROOF.into(), 1, &scopes(tokens)),
                Err(InvalidTokenResponse),
                "{tokens:?}"
            );
        }
        let not_utf8 = vec![Opaque::new(vec![0xFF])];
        assert_eq!(
            TokenResponse::new(PROOF.into(), 1, &not_utf8),
            Err(InvalidTokenResponse)
        );
    }
}
