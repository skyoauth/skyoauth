//! Verification of an inbound compact JWS proof (M2 WP2: tasks T11.5,
//! T24.3 and the inbound half of T20.4): strict parsing, the header
//! policy, the signature over the validated keys of [`crate::jwk`], and
//! the issuer, audience and time claims.
//!
//! This module is pure, as [`crate::jwk`] is: no I/O, no database and no
//! clock (`now` is a parameter). It does not select the source or its
//! keys: the caller (WP3 for `uploaded_jwks`, WP7 for `oidc_discovery`)
//! passes the keys of the one explicitly selected source (T11.7), its
//! issuer, audiences and algorithm list, and acts on the result; a
//! [`JwsError::UnknownKid`] is where a refetch policy (OQ-LT-11) would
//! apply, never a search of other sources. Nor does it enforce the
//! signature algorithm policy's `blocked` state (WP17) or decide anything
//! about bindings, grants or replay (WP4).
//!
//! # Sources
//!
//! - Tasks T11.5: "JWT jku/x5u/embedded jwk/unknown kid cannot change
//!   configured trust." T24.3: "Reject disallowed issuer/fake keys/alg/
//!   conflicting kid/private keys/unsafe URLs/cross-tenant keysets" (the
//!   verifier's part: issuer, keys, `alg`, `kid`; private keys and URLs
//!   are the upload's, [`crate::jwk`]). T20.4's inbound half: issuer,
//!   audience, type, signature, time and key errors of a proof.
//! - Design section 5.4 and ADR-005 item 8: "Reject unregistered sources,
//!   token `jku`/`x5u`/embedded-key trust, `alg=none`, weak substitution,
//!   private-key uploads and arbitrary redirects. Bound input sizes, claim
//!   complexity, clocks and key refresh." Identity-registry section 12:
//!   "token-supplied key URL or embedded key: Reject".
//! - Token-profiles TP-013 (`none` refused, an allowed asymmetric
//!   algorithm of the selected trust set), TP-014 (the `kid` names a key
//!   of the set already selected), TP-015 and TP-060 (skew: default 60 s,
//!   ceiling 120 s; lifetimes OQ-LT-16). Those rules are written for
//!   SkyOAuth's own credentials; this module applies their inbound reading
//!   to a proof.
//! - The replay keys ([`crate::replay_keys`], WP1): a proof's lifetime is
//!   `exp - iat`, `iat` required, bounded by the single-use writer's
//!   maximum proof TTL. Identity-registry: a source's `audiences` are the
//!   exact proof audiences and `algorithms` its algorithm allowlist.
//! - RFC 7515 (JWS), RFC 7518 sections 3.3 to 3.5 (algorithms), RFC 7519
//!   section 4.1 (registered claims), RFC 8037 (`EdDSA`) and RFC 8725
//!   (one algorithm per key, sections 3.1 and 2.1).
//!
//! A rule no source states is marked "(inferred)": each such choice is the
//! strictest reading found, open to review.
//!
//! # Rules
//!
//! In this order ([`verify_proof`]); the first failure is the refusal.
//!
//! 1. **Shape.** At most [`MAX_TOKEN_BYTES`] (16 KiB) of text, checked
//!    first (inferred); exactly three `.`-separated parts (no JWE, no
//!    detached or unencoded payload); each canonical unpadded base64url
//!    ([`crate::jwk`]'s decoder: no padding, no character outside the
//!    URL-safe alphabet, no nonzero trailing bits, not empty). The header
//!    is at most [`MAX_HEADER_BYTES`] (1 KiB) and the payload at most
//!    [`MAX_PAYLOAD_BYTES`] (8 KiB) decoded, each also bounded encoded
//!    before it is decoded (both inferred).
//! 2. **Header JSON.** Strict JSON (the `json` submodule): one value, no
//!    member named twice in any object at any depth (`serde_json::Value`
//!    would keep the last), no NUL character, at most [`MAX_DEPTH`] nested
//!    arrays and objects (inferred); an object.
//! 3. **Header policy.** [`REFUSED_HEADER_MEMBERS`] (`jku`, `x5u`, `jwk`,
//!    `x5c`, `crit`) refused whatever their value; any member outside
//!    [`HEADER_MEMBERS`] (`alg`, `kid`, `typ`, `x5t`, `x5t#S256`) refused
//!    (inferred). `alg` required: `none` and `HS*` refused by name, a name
//!    [`Algorithm::from_name`] does not know refused, and the algorithm
//!    must be in the source's list ([`ProofRules::algorithms`]). `typ`
//!    absent or exactly [`ACCEPTED_TYP`] (`JWT`) (inferred). `x5t` and
//!    `x5t#S256`, when present, canonical base64url of 20 and 32 octets
//!    (inferred), and otherwise unused. `kid` required (inferred: TP-014;
//!    no key is tried without one).
//! 4. **Key.** The key is the one candidate whose `kid` equals the
//!    header's, byte for byte. None is [`JwsError::UnknownKid`]; two
//!    candidates with that `kid` but different keys or algorithms are
//!    [`JwsError::ConflictingKid`] (the same key twice, as two live
//!    versions overlap, is one). The header's `alg` must be the key's one
//!    algorithm ([`PublicJwk::algorithm`]), so a token cannot pick `RS256`
//!    for a `PS256` key, nor any algorithm for another key type. So the
//!    header never adds a key, a key location or an algorithm: an unknown
//!    or conflicting `kid` refuses and changes no trust (T11.5).
//! 5. **Signature.** Verified with `aws-lc-rs` (the `signature`
//!    submodule) over the ASCII signing input, the first two parts as
//!    received; a signature of the wrong length is refused before.
//! 6. **Payload JSON.** Parsed only after the signature verifies, by the
//!    same strict rules; an object.
//! 7. **Claims** (the `claims` submodule). `iss` a string equal to the
//!    source's exact issuer, byte for byte. `aud` a string or a nonempty
//!    array of distinct strings, every one of them among the source's
//!    audiences (inferred: all, not one). `sub` and `jti`, when present,
//!    nonempty strings (inferred). `exp` and `iat` required, `nbf`
//!    optional and checked when present (lead ruling on #641: issuers
//!    omit it), each a JSON integer from 0 to [`MAX_NUMERIC_DATE`]
//!    (inferred: no fraction). `iat < exp` and `nbf < exp` (inferred: a
//!    positive lifetime); `exp - iat` at most
//!    [`ProofRules::max_lifetime`]. With the skew `s`: refused when
//!    `now >= exp + s`, `nbf > now + s` or `iat > now + s` (RFC 7519
//!    sections 4.1.4 and 4.1.5, `exp` exclusive and `nbf` inclusive). No
//!    order of `nbf` and `iat` is required: GitHub's tokens set `nbf`
//!    before `iat`. Any other claim is kept, unchecked, for the binding
//!    match (WP4).
//!
//! The rules themselves are checked where they are built: a
//! [`ClockSkew`] is 1 to [`ClockSkew::CEILING_SECONDS`] (120) seconds,
//! [`ClockSkew::DEFAULT`] 60 (TP-060; positive, lifetimes LT-006); a
//! [`MaxProofLifetime`] is 1 to [`MaxProofLifetime::CEILING_SECONDS`]
//! (86,400) seconds (inferred: the ceiling of the replay keys' maximum proof
//! TTL, whose floor of 60 seconds is not applied here). There is no default
//! lifetime: what an empty `proof_bounds` means is the caller's
//! ([`crate::verifier`], identity-registry IR-153).
//!
//! # Result
//!
//! A [`VerifiedProof`], which only [`verify_proof`] builds: the algorithm,
//! the verifying key's `kid` and RFC 7638 thumbprint (from which the caller
//! finds the keyset version, as [`crate::jwk::LiveKey::version_ids`] lists
//! them), the audiences, `sub`, `jti`, `iat`, `nbf` and `exp`, and every
//! top-level claim as parsed. What V2 (WP4) needs of a verified token is
//! there: its claims for the binding match, `exp` for the proof's expiry
//! and the consumption's `retain_until`, `jti` for a single-use source, and
//! the key for the uploaded key version. The issuer is the rules', so it
//! is not repeated.
//!
//! # Errors
//!
//! [`JwsError`] names a fixed member or claim name, a part of the token, or
//! an algorithm the verifier knows, never text copied from the token: no
//! variant holds a `kid`, a claim value, an unexpected member's name or
//! any of the token's octets, and the JSON parser's own message is
//! dropped. [`VerifiedProof`]'s `Debug` prints the algorithm, the key's
//! `kid` and thumbprint (the key's, which the token's `kid` matched) and
//! the number of claims, never a claim's value, the times included.
//!
//! # Keys
//!
//! The keys passed must come from a full [`crate::jwk::validate_keyset`]
//! or [`crate::jwk::parse_jwk_set`] pass, whose point checks ran (the
//! module docs of [`crate::jwk`], "Follow-ups"), not from
//! [`crate::jwk::parse_stored`]: the types do not tell them apart. So the
//! verifier does not rely on it for the one point that would let anyone
//! sign: it refuses a weak Ed25519 public key itself (`aws-lc-rs` checks
//! an EC point as it verifies).

mod claims;
mod header;
mod json;
mod signature;
#[cfg(test)]
mod tests;

use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::{Map, Value};

pub use claims::MAX_NUMERIC_DATE;
pub use header::{ACCEPTED_TYP, HEADER_MEMBERS, REFUSED_HEADER_MEMBERS};
pub use json::MAX_DEPTH;
// Crate-private: `crate::fetched_keys` reads an issuer's documents with it.
pub(crate) use json::parse as parse_json;
/// The signature check alone, for the signer's unit tests: an access token
/// is no proof, so [`verify_proof`] refuses its `typ`.
#[cfg(test)]
pub(crate) use signature::verify as verify_signature;

use crate::jwk::{Algorithm, Base64urlError, Kid, PublicJwk, Thumbprint, base64url};
use json::JsonRefusal;

/// The longest compact JWS accepted, in bytes (inferred; checked before
/// anything else).
pub const MAX_TOKEN_BYTES: usize = 16 * 1024;
/// The longest decoded protected header, in bytes (inferred).
pub const MAX_HEADER_BYTES: usize = 1024;
/// The longest decoded payload, in bytes (inferred).
pub const MAX_PAYLOAD_BYTES: usize = 8 * 1024;

/// The allowed clock skew, in whole seconds: 1 to
/// [`ClockSkew::CEILING_SECONDS`] (TP-060, lifetimes OQ-LT-16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockSkew(u64);

impl ClockSkew {
    /// The default skew, 60 s.
    pub const DEFAULT: Self = Self(60);
    /// The ceiling, 120 s: a larger configured value is refused.
    pub const CEILING_SECONDS: u64 = 120;

    /// The skew of `seconds`, refused when 0 (lifetimes LT-006: durations
    /// are positive) or above the ceiling.
    pub fn from_seconds(seconds: u64) -> Result<Self, RulesError> {
        if seconds == 0 || seconds > Self::CEILING_SECONDS {
            return Err(RulesError::Skew);
        }
        Ok(Self(seconds))
    }

    /// The skew in seconds.
    pub const fn seconds(self) -> u64 {
        self.0
    }
}

impl Default for ClockSkew {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The longest proof lifetime, `exp - iat`, in whole seconds: 1 to
/// [`MaxProofLifetime::CEILING_SECONDS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaxProofLifetime(u64);

impl MaxProofLifetime {
    /// The ceiling, 86,400 s (inferred: the upper bound of the replay
    /// keys' `max_proof_ttl_seconds`, [`crate::replay_keys`]).
    pub const CEILING_SECONDS: u64 = 86_400;

    /// The bound of `seconds`, refused when 0 or above the ceiling.
    pub fn from_seconds(seconds: u64) -> Result<Self, RulesError> {
        if seconds == 0 || seconds > Self::CEILING_SECONDS {
            return Err(RulesError::Lifetime);
        }
        Ok(Self(seconds))
    }

    /// The bound in seconds.
    pub const fn seconds(self) -> u64 {
        self.0
    }
}

/// Why a [`ClockSkew`] or [`MaxProofLifetime`] is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulesError {
    /// The skew is 0 or above [`ClockSkew::CEILING_SECONDS`].
    Skew,
    /// The lifetime is 0 or above [`MaxProofLifetime::CEILING_SECONDS`].
    Lifetime,
}

impl fmt::Display for RulesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Skew => write!(
                f,
                "the clock skew must be 1 to {} seconds",
                ClockSkew::CEILING_SECONDS
            ),
            Self::Lifetime => write!(
                f,
                "the maximum proof lifetime must be 1 to {} seconds",
                MaxProofLifetime::CEILING_SECONDS
            ),
        }
    }
}

impl std::error::Error for RulesError {}

/// What the selected source accepts: its exact issuer, its proof audiences
/// and algorithm list, the instance's skew and the proof lifetime bound.
/// An empty audience or algorithm list accepts nothing.
#[derive(Debug, Clone, Copy)]
pub struct ProofRules<'a> {
    /// The source's `exact_issuer`, compared byte for byte with `iss`.
    pub issuer: &'a str,
    /// The source's `audiences`.
    pub audiences: &'a [String],
    /// The source's `algorithms`, parsed.
    pub algorithms: &'a [Algorithm],
    pub skew: ClockSkew,
    pub max_lifetime: MaxProofLifetime,
}

/// A part of the compact serialization, as errors name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The whole token.
    Token,
    /// The protected header.
    Header,
    /// The payload, the claims set.
    Payload,
    /// The signature.
    Signature,
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Token => "the token",
            Self::Header => "the header",
            Self::Payload => "the payload",
            Self::Signature => "the signature",
        })
    }
}

/// Why a proof is refused. No variant holds text or octets of the token
/// (see the module docs, "Errors").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwsError {
    /// The token, or the header or payload encoded or decoded, is longer
    /// than its bound.
    TooLarge(Part),
    /// Not three `.`-separated parts.
    Malformed,
    /// A part is not canonical unpadded base64url.
    Encoding { part: Part, reason: Base64urlError },
    /// The header or payload is not one JSON value in UTF-8.
    InvalidJson(Part),
    /// An object of the header or payload names a member twice.
    DuplicateMember(Part),
    /// Arrays and objects nest deeper than [`MAX_DEPTH`].
    TooDeep(Part),
    /// A string or member name holds a NUL character.
    NulCharacter(Part),
    /// The header or payload is not a JSON object.
    NotAnObject(Part),
    /// One of [`REFUSED_HEADER_MEMBERS`] is present.
    RefusedHeaderMember(&'static str),
    /// A header member outside [`HEADER_MEMBERS`] is present. It is not
    /// named: the name is token text.
    UnexpectedHeaderMember,
    /// `alg` or `kid` is absent.
    MissingHeaderMember(&'static str),
    /// A header member is not a JSON string.
    HeaderMemberType(&'static str),
    /// `x5t` or `x5t#S256` is not canonical base64url of 20 or 32 octets.
    HeaderMemberForm(&'static str),
    /// `alg` is `none`.
    AlgorithmNone,
    /// `alg` is a symmetric (`HS*`) algorithm.
    SymmetricAlgorithm,
    /// `alg` names no algorithm this verifier knows.
    UnsupportedAlgorithm,
    /// `alg` is not in the source's algorithm list.
    AlgorithmNotAllowed(Algorithm),
    /// `typ` is present and not [`ACCEPTED_TYP`].
    Type,
    /// No candidate key has the header's `kid`.
    UnknownKid,
    /// Two candidate keys have the header's `kid` with different keys or
    /// algorithms.
    ConflictingKid,
    /// `alg` is not the selected key's one algorithm.
    AlgorithmKeyMismatch(Algorithm),
    /// The signature is not the length the key's algorithm gives.
    SignatureLength,
    /// The signature does not verify.
    Signature,
    /// A required claim is absent.
    MissingClaim(&'static str),
    /// A claim has the wrong JSON type (a NumericDate that is not a
    /// nonnegative integer included).
    ClaimType(&'static str),
    /// A claim has a value outside its bounds: an empty `sub` or `jti`, an
    /// empty or repeating `aud` array, a NumericDate above
    /// [`MAX_NUMERIC_DATE`].
    ClaimValue(&'static str),
    /// `iss` is not the source's issuer.
    Issuer,
    /// An audience of the token is not one of the source's.
    Audience,
    /// `iat` or `nbf` is not before `exp`.
    EmptyLifetime,
    /// `exp - iat` is above the rules' maximum lifetime.
    LifetimeTooLong,
    /// `now` is at or after `exp` plus the skew.
    Expired,
    /// `nbf` is after `now` plus the skew.
    NotYetValid,
    /// `iat` is after `now` plus the skew.
    IssuedInFuture,
    /// `now` is before the Unix epoch.
    Clock,
}

impl fmt::Display for JwsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(part) => write!(f, "{part} is too large"),
            Self::Malformed => f.write_str("the token is not three dot-separated parts"),
            Self::Encoding { part, reason } => {
                write!(f, "{part} is not canonical unpadded base64url: {reason}")
            }
            Self::InvalidJson(part) => write!(f, "{part} is not JSON"),
            Self::DuplicateMember(part) => write!(f, "{part} names a member twice"),
            Self::TooDeep(part) => write!(f, "{part} nests deeper than {MAX_DEPTH}"),
            Self::NulCharacter(part) => write!(f, "{part} holds a NUL character"),
            Self::NotAnObject(part) => write!(f, "{part} is not a JSON object"),
            Self::RefusedHeaderMember(member) => {
                write!(f, "header member \"{member}\" is refused")
            }
            Self::UnexpectedHeaderMember => {
                f.write_str("a header member outside the allowlist is present")
            }
            Self::MissingHeaderMember(member) => {
                write!(f, "header member \"{member}\" is missing")
            }
            Self::HeaderMemberType(member) => {
                write!(f, "header member \"{member}\" is not a string")
            }
            Self::HeaderMemberForm(member) => {
                write!(
                    f,
                    "header member \"{member}\" is not a certificate thumbprint"
                )
            }
            Self::AlgorithmNone => f.write_str("alg \"none\" is refused"),
            Self::SymmetricAlgorithm => f.write_str("a symmetric alg is refused"),
            Self::UnsupportedAlgorithm => f.write_str("alg is not a supported algorithm"),
            Self::AlgorithmNotAllowed(alg) => write!(f, "alg {alg} is not allowed by the source"),
            Self::Type => f.write_str("typ is not accepted"),
            Self::UnknownKid => f.write_str("no key of the source has the token's kid"),
            Self::ConflictingKid => {
                f.write_str("the source's keys give the token's kid different keys")
            }
            Self::AlgorithmKeyMismatch(alg) => write!(f, "alg {alg} is not the key's algorithm"),
            Self::SignatureLength => f.write_str("the signature has the wrong length"),
            Self::Signature => f.write_str("the signature does not verify"),
            Self::MissingClaim(claim) => write!(f, "claim \"{claim}\" is missing"),
            Self::ClaimType(claim) => write!(f, "claim \"{claim}\" has the wrong type"),
            Self::ClaimValue(claim) => write!(f, "claim \"{claim}\" is out of bounds"),
            Self::Issuer => f.write_str("iss is not the source's issuer"),
            Self::Audience => f.write_str("an audience is not one of the source's"),
            Self::EmptyLifetime => f.write_str("iat or nbf is not before exp"),
            Self::LifetimeTooLong => f.write_str("the proof's lifetime is too long"),
            Self::Expired => f.write_str("the proof has expired"),
            Self::NotYetValid => f.write_str("the proof is not yet valid"),
            Self::IssuedInFuture => f.write_str("the proof is issued in the future"),
            Self::Clock => f.write_str("the time is before the Unix epoch"),
        }
    }
}

impl std::error::Error for JwsError {}

/// A proof that passed every rule. Built only by [`verify_proof`]; its
/// members are read-only. `Debug` prints no claim value.
#[derive(Clone, PartialEq)]
pub struct VerifiedProof {
    algorithm: Algorithm,
    kid: Kid,
    thumbprint: Thumbprint,
    audiences: Vec<String>,
    subject: Option<String>,
    jti: Option<String>,
    issued_at: u64,
    not_before: Option<u64>,
    expires_at: u64,
    claims: Map<String, Value>,
}

impl VerifiedProof {
    /// The algorithm the signature verified under.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The verifying key's `kid`, equal to the header's.
    pub fn kid(&self) -> &Kid {
        &self.kid
    }

    /// The verifying key's RFC 7638 thumbprint.
    pub fn thumbprint(&self) -> &Thumbprint {
        &self.thumbprint
    }

    /// The token's audiences, in its order, each one of the source's.
    pub fn audiences(&self) -> &[String] {
        &self.audiences
    }

    /// `sub`, when present.
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// `jti`, when present: a nonempty string.
    pub fn jti(&self) -> Option<&str> {
        self.jti.as_deref()
    }

    /// `iat`, seconds since the Unix epoch.
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// `nbf`, when present, seconds since the Unix epoch.
    pub fn not_before(&self) -> Option<u64> {
        self.not_before
    }

    /// `exp`, seconds since the Unix epoch.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Every top-level claim, as parsed (strict JSON).
    pub fn claims(&self) -> &Map<String, Value> {
        &self.claims
    }

    /// The claim `name` when it is a JSON string.
    pub fn string_claim(&self, name: &str) -> Option<&str> {
        self.claims.get(name).and_then(Value::as_str)
    }
}

impl fmt::Debug for VerifiedProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedProof")
            .field("algorithm", &self.algorithm)
            .field("kid", &self.kid)
            .field("thumbprint", &self.thumbprint)
            .field("claims", &self.claims.len())
            .finish_non_exhaustive()
    }
}

/// The longest base64url text that decodes to at most `bytes` octets.
const fn encoded_bound(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}

/// Decodes `text`, a part of the token, when it is at most `limit` octets
/// decoded.
fn decode_part(text: &str, part: Part, limit: usize) -> Result<Vec<u8>, JwsError> {
    if text.len() > encoded_bound(limit) {
        return Err(JwsError::TooLarge(part));
    }
    let octets = base64url::decode(text).map_err(|reason| JwsError::Encoding { part, reason })?;
    if octets.len() > limit {
        return Err(JwsError::TooLarge(part));
    }
    Ok(octets)
}

/// Parses `octets`, a part of the token, as strict JSON.
fn parse_part(octets: &[u8], part: Part) -> Result<Value, JwsError> {
    json::parse(octets).map_err(|refusal| match refusal {
        JsonRefusal::Invalid => JwsError::InvalidJson(part),
        JsonRefusal::DuplicateMember => JwsError::DuplicateMember(part),
        JsonRefusal::TooDeep => JwsError::TooDeep(part),
        JsonRefusal::Nul => JwsError::NulCharacter(part),
    })
}

/// The one key of `keys` whose `kid` is `kid` (see the module docs,
/// "Rules", step 4).
fn select_key<'k>(
    kid: &str,
    keys: impl IntoIterator<Item = &'k PublicJwk>,
) -> Result<&'k PublicJwk, JwsError> {
    let mut selected: Option<&PublicJwk> = None;
    for key in keys.into_iter().filter(|key| key.kid().as_str() == kid) {
        match selected {
            None => selected = Some(key),
            Some(first)
                if first.thumbprint() == key.thumbprint()
                    && first.algorithm() == key.algorithm() => {}
            Some(_) => return Err(JwsError::ConflictingKid),
        }
    }
    selected.ok_or(JwsError::UnknownKid)
}

/// A token's parts, decoded, and its checked header.
struct Parsed<'t> {
    header: header::Header,
    signing_input: &'t str,
    payload_octets: Vec<u8>,
    signature_octets: Vec<u8>,
}

/// The rules of `token` that need no key: its size, form and encodings,
/// and its header against the `allowed` algorithms. A caller with a cost
/// in getting the keys applies them first; [`verify_proof`] applies them
/// too. Gives the header's `kid`, which names no key until one verifies.
pub(crate) fn check_header(token: &str, allowed: &[Algorithm]) -> Result<String, JwsError> {
    parse(token, allowed).map(|parsed| parsed.header.kid)
}

fn parse<'t>(token: &'t str, allowed: &[Algorithm]) -> Result<Parsed<'t>, JwsError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(JwsError::TooLarge(Part::Token));
    }
    let mut parts = token.split('.');
    let (Some(header_text), Some(payload_text), Some(signature_text), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwsError::Malformed);
    };
    // All three encodings before anything is read from them: a token that
    // is badly encoded is never reported as an unknown key.
    let header_octets = decode_part(header_text, Part::Header, MAX_HEADER_BYTES)?;
    let payload_octets = decode_part(payload_text, Part::Payload, MAX_PAYLOAD_BYTES)?;
    let signature_octets =
        base64url::decode(signature_text).map_err(|reason| JwsError::Encoding {
            part: Part::Signature,
            reason,
        })?;
    let header = header::check(parse_part(&header_octets, Part::Header)?, allowed)?;
    Ok(Parsed {
        header,
        // The encoded header, `.`, the encoded payload.
        signing_input: &token[..header_text.len() + 1 + payload_text.len()],
        payload_octets,
        signature_octets,
    })
}

/// Verifies `token`, a compact JWS, with the keys of the selected source
/// under `rules` at `now` (see the module docs for the rules and their
/// order).
pub fn verify_proof<'k>(
    token: &str,
    keys: impl IntoIterator<Item = &'k PublicJwk>,
    rules: &ProofRules<'_>,
    now: SystemTime,
) -> Result<VerifiedProof, JwsError> {
    let Parsed {
        header,
        signing_input,
        payload_octets,
        signature_octets,
    } = parse(token, rules.algorithms)?;
    let key = select_key(&header.kid, keys)?;
    if header.alg != key.algorithm() {
        return Err(JwsError::AlgorithmKeyMismatch(header.alg));
    }
    signature::verify(key, signing_input.as_bytes(), &signature_octets)?;
    let now = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| JwsError::Clock)?
        .as_secs();
    let checked = claims::check(parse_part(&payload_octets, Part::Payload)?, rules, now)?;
    Ok(VerifiedProof {
        algorithm: key.algorithm(),
        kid: key.kid().clone(),
        thumbprint: key.thumbprint().clone(),
        audiences: checked.audiences,
        subject: checked.subject,
        jti: checked.jti,
        issued_at: checked.issued_at,
        not_before: checked.not_before,
        expires_at: checked.expires_at,
        claims: checked.claims,
    })
}
