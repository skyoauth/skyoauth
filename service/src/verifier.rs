//! The selected-source verifier for `uploaded_jwks` trust sources (T11.7,
//! T24.1, T24.2): a presented proof is checked against the one source the
//! caller names, and nothing else. No route calls it yet.
//!
//! - **Selection.** [`SourceVerifier::verify`] takes the source's ID. The
//!   tenant, the keyset, the issuer, the audiences and the algorithms all
//!   come from that row. No source or key is looked for by the token's
//!   `iss` or `kid`, so no other source is ever tried after a refusal.
//! - **One snapshot.** The source, its parent keyset and the keyset's
//!   enabled versions are read in one `REPEATABLE READ`, read-only
//!   transaction, which ends before any key is parsed or signature checked.
//! - **Usable.** The source is `enabled` and `uploaded_jwks`, its parent
//!   keyset is `enabled` (identity-registry IR-052), and at least one
//!   enabled version's window `[effective_at, expires_at)` holds `now`. A
//!   window has no clock skew: it is the operator's, not the issuer's.
//! - **Proof.** The keys of those versions, each version parsed in full
//!   ([`parse_jwk_set`], every point check), then [`jws::verify_proof`]
//!   with the source's `exact_issuer`, `audiences` and `algorithms`, the
//!   instance's skew and the source's proof lifetime bound (IR-153).
//! - **Evidence.** [`SourceEvidence`] names what was verified under: the
//!   source and keyset revisions and the one version whose key matched. A
//!   key in several active versions is reported under the version that
//!   expires last (one that never expires first), then the lowest ID.
//!
//! Not checked here: the tenant's status and the grant (the decision core,
//! WP4), replay (WP6, WP9), and keys the signature algorithm policy blocks
//! (WP17). The refusal reasons are for logs and audit: the token endpoint
//! (WP6) answers them alike, and only [`VerifyError::Store`] as unavailable.
//!
//! Parsing a version costs point arithmetic per key, so each version is
//! parsed once per process and kept while its stored text is unchanged.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex, PoisonError},
    time::SystemTime,
};

use serde_json::Value;

use crate::{
    jwk::{Algorithm, JwkSet, KNOWN_ALGORITHMS, PublicJwk, parse_jwk_set},
    jws::{
        self, ClockSkew, JwsError, MAX_TOKEN_BYTES, MaxProofLifetime, Part, ProofRules,
        VerifiedProof,
    },
    persistence::{
        PgPool,
        registry::{
            self, AssertionProfile, RegistryError, ReplayMode, SelectedVersion, Status,
            TrustKeyset, TrustSourceKind, TrustSourceText,
        },
    },
};

/// The one member a `proof_bounds` object may hold (IR-153).
pub const MAX_LIFETIME_MEMBER: &str = "max_lifetime_seconds";

/// The proof lifetime bound of a source whose `proof_bounds` names none
/// (IR-153).
pub const DEFAULT_MAX_LIFETIME_SECONDS: u64 = 3600;

/// The longest source ID looked up: the `0004` bound of a source's ID.
const MAX_SOURCE_ID_BYTES: usize = 255;

/// The most parsed versions kept; past it the cache starts again.
const CACHED_VERSIONS: usize = 1024;

/// The snapshot the rows are read in.
const BEGIN_SNAPSHOT: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";

/// Why a proof was not verified. No variant holds a value of the token or
/// of a key.
#[derive(Debug)]
pub enum VerifyError {
    /// No trust source has the ID.
    UnknownSource,
    /// The source is disabled.
    SourceDisabled,
    /// The source is not an `uploaded_jwks` one.
    NotUploadedKeys,
    /// The source's `proof_bounds` is not as IR-153 has it.
    ProofBounds,
    /// The source's parent keyset is disabled.
    KeysetDisabled,
    /// No enabled version's window holds `now`.
    NoActiveVersion,
    /// The proof breaks a rule of [`jws::verify_proof`].
    Proof(JwsError),
    /// The store could not be read.
    Store(RegistryError),
    /// A stored row breaks the rules it was written under: an active
    /// version's keys do not parse, or the parent keyset is missing.
    StoredData,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownSource => f.write_str("no such trust source"),
            Self::SourceDisabled => f.write_str("the trust source is disabled"),
            Self::NotUploadedKeys => f.write_str("the trust source holds no uploaded keys"),
            Self::ProofBounds => f.write_str("the trust source's proof_bounds is not valid"),
            Self::KeysetDisabled => f.write_str("the trust source's keyset is disabled"),
            Self::NoActiveVersion => f.write_str("the keyset has no active version"),
            Self::Proof(err) => write!(f, "the proof was refused: {err}"),
            Self::Store(err) => write!(f, "the trust source could not be read: {err}"),
            Self::StoredData => f.write_str("the stored keyset could not be read"),
        }
    }
}

impl std::error::Error for VerifyError {}

impl From<RegistryError> for VerifyError {
    fn from(err: RegistryError) -> Self {
        Self::Store(err)
    }
}

impl From<sqlx::Error> for VerifyError {
    fn from(err: sqlx::Error) -> Self {
        Self::Store(err.into())
    }
}

/// A verified proof and what it was verified under. Built only by
/// [`SourceVerifier::verify`]; read-only. `Debug` prints no claim value.
#[derive(Debug, Clone)]
pub struct SourceEvidence {
    tenant_id: String,
    source_id: String,
    source_revision: i64,
    keyset_id: String,
    keyset_revision: i64,
    version_id: String,
    version_revision: i64,
    version_fingerprint: String,
    replay_mode: ReplayMode,
    assertion_profile: AssertionProfile,
    proof: VerifiedProof,
}

impl SourceEvidence {
    /// The source's tenant.
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn source_id(&self) -> &str {
        &self.source_id
    }

    pub fn source_revision(&self) -> i64 {
        self.source_revision
    }

    pub fn keyset_id(&self) -> &str {
        &self.keyset_id
    }

    pub fn keyset_revision(&self) -> i64 {
        self.keyset_revision
    }

    /// The version whose key verified the proof.
    pub fn version_id(&self) -> &str {
        &self.version_id
    }

    pub fn version_revision(&self) -> i64 {
        self.version_revision
    }

    pub fn version_fingerprint(&self) -> &str {
        &self.version_fingerprint
    }

    pub fn replay_mode(&self) -> ReplayMode {
        self.replay_mode
    }

    pub fn assertion_profile(&self) -> AssertionProfile {
        self.assertion_profile
    }

    pub fn proof(&self) -> &VerifiedProof {
        &self.proof
    }
}

/// The rows of one snapshot.
struct Selected {
    source: TrustSourceText,
    keyset: TrustKeyset,
    versions: Vec<SelectedVersion>,
}

/// A version's stored text and the keys it parsed to.
struct Cached {
    stored: String,
    keys: Arc<JwkSet>,
}

/// Verifies proofs against selected `uploaded_jwks` sources; holds the
/// parsed key versions.
#[derive(Default)]
pub struct SourceVerifier {
    cache: Mutex<HashMap<String, Cached>>,
}

impl SourceVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Verifies `token` against the trust source `source_id` at `now`, with
    /// the instance's `skew` (see the module documentation).
    ///
    /// # Errors
    ///
    /// The first rule broken: of the source, then its `proof_bounds`, its
    /// keyset, the keyset's versions and the proof. A token over
    /// [`MAX_TOKEN_BYTES`] is refused before the store is read, and
    /// [`VerifyError::Store`] or [`VerifyError::StoredData`] can come at any
    /// read.
    pub async fn verify(
        &self,
        pool: &PgPool,
        source_id: &str,
        token: &str,
        now: SystemTime,
        skew: ClockSkew,
    ) -> Result<SourceEvidence, VerifyError> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(VerifyError::Proof(JwsError::TooLarge(Part::Token)));
        }
        // No stored ID is such a string, and PostgreSQL refuses a NUL with
        // an error that would read as the store failing.
        if source_id.len() > MAX_SOURCE_ID_BYTES || source_id.contains('\0') {
            return Err(VerifyError::UnknownSource);
        }
        let Selected {
            source:
                TrustSourceText {
                    source,
                    proof_bounds,
                },
            keyset,
            versions,
        } = read(pool, source_id).await?;
        let max_lifetime = max_lifetime(&proof_bounds)?;
        if keyset.status != Status::Enabled {
            return Err(VerifyError::KeysetDisabled);
        }
        let mut active = Vec::new();
        for row in versions {
            if holds(&row, now) {
                let keys = self.keys(&row)?;
                active.push((row, keys));
            }
        }
        if active.is_empty() {
            return Err(VerifyError::NoActiveVersion);
        }
        // A name this build does not know accepts nothing.
        let algorithms: Vec<Algorithm> = source
            .algorithms
            .iter()
            .flatten()
            .filter_map(|name| Algorithm::from_name(name))
            .collect();
        let rules = ProofRules {
            issuer: &source.exact_issuer,
            audiences: &source.audiences,
            algorithms: &algorithms,
            skew,
            max_lifetime,
        };
        let proof = jws::verify_proof(
            token,
            active.iter().flat_map(|(_, keys)| keys.keys()),
            &rules,
            now,
        )
        .map_err(VerifyError::Proof)?;
        let matched =
            |key: &PublicJwk| key.kid() == proof.kid() && key.thumbprint() == proof.thumbprint();
        let (row, _) = active
            .into_iter()
            .filter(|(_, keys)| keys.keys().iter().any(matched))
            .min_by(|(a, _), (b, _)| {
                let (a, b) = (&a.version, &b.version);
                // Latest expiry first, none before any; then the ID.
                (a.expires_at.is_some().cmp(&b.expires_at.is_some()))
                    .then_with(|| b.expires_at.cmp(&a.expires_at))
                    .then_with(|| a.id.cmp(&b.id))
            })
            // The proof's key came from one of them.
            .ok_or(VerifyError::StoredData)?;
        Ok(SourceEvidence {
            tenant_id: source.tenant_id,
            source_id: source.id,
            source_revision: source.revision,
            keyset_id: keyset.id,
            keyset_revision: keyset.revision,
            version_id: row.version.id,
            version_revision: row.version.revision,
            version_fingerprint: row.fingerprint,
            replay_mode: source.replay_mode,
            assertion_profile: source.assertion_profile,
            proof,
        })
    }

    /// The keys of `row`, parsed in full now or before.
    fn keys(&self, row: &SelectedVersion) -> Result<Arc<JwkSet>, VerifyError> {
        let id = &row.version.id;
        let stored = &row.version.public_jwks;
        let cache = || self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(cached) = cache().get(id)
            && cached.stored == *stored
        {
            return Ok(Arc::clone(&cached.keys));
        }
        // Parsed outside the lock, on the caller's task: no blocking pool
        // that an unauthenticated caller could fill.
        let value: Value = serde_json::from_str(stored).map_err(|_| VerifyError::StoredData)?;
        let keys = parse_jwk_set(&value, &KNOWN_ALGORITHMS).map_err(|_| VerifyError::StoredData)?;
        let keys = Arc::new(keys);
        let mut cache = cache();
        if cache.len() >= CACHED_VERSIONS && !cache.contains_key(id) {
            cache.clear();
        }
        let cached = Cached {
            stored: stored.clone(),
            keys: Arc::clone(&keys),
        };
        cache.insert(id.clone(), cached);
        Ok(keys)
    }
}

/// The rows the verification of `source_id` reads, in one snapshot; the
/// source is refused here when it is absent, disabled or of another kind,
/// before anything else is read.
async fn read(pool: &PgPool, source_id: &str) -> Result<Selected, VerifyError> {
    let mut snapshot = pool.begin_with(BEGIN_SNAPSHOT).await?;
    let source = registry::read_selected_source(&mut *snapshot, source_id)
        .await?
        .ok_or(VerifyError::UnknownSource)?;
    let row = &source.source;
    if row.status != Status::Enabled {
        return Err(VerifyError::SourceDisabled);
    }
    let (TrustSourceKind::UploadedJwks, Some(keyset_id)) = (row.kind, &row.jwks_keyset_id) else {
        return Err(VerifyError::NotUploadedKeys);
    };
    let keyset = match registry::get_trust_keyset(&mut *snapshot, &row.tenant_id, keyset_id).await {
        Err(RegistryError::NotFound) => return Err(VerifyError::StoredData),
        keyset => keyset?,
    };
    let versions =
        registry::read_selected_versions(&mut *snapshot, &row.tenant_id, keyset_id).await?;
    snapshot.commit().await?;
    Ok(Selected {
        source,
        keyset,
        versions,
    })
}

/// Whether `row`'s window `[effective_at, expires_at)` holds `now`.
fn holds(row: &SelectedVersion, now: SystemTime) -> bool {
    row.version.effective_at <= now && row.version.expires_at.is_none_or(|end| now < end)
}

/// The proof lifetime bound of a source's stored `proof_bounds` (IR-153):
/// an object, empty or holding [`MAX_LIFETIME_MEMBER`] alone, an integer
/// from 1 to [`MaxProofLifetime::CEILING_SECONDS`].
fn max_lifetime(proof_bounds: &str) -> Result<MaxProofLifetime, VerifyError> {
    let Ok(Value::Object(members)) = serde_json::from_str(proof_bounds) else {
        return Err(VerifyError::ProofBounds);
    };
    let seconds = match members.get(MAX_LIFETIME_MEMBER) {
        None if members.is_empty() => Some(DEFAULT_MAX_LIFETIME_SECONDS),
        Some(value) if members.len() == 1 => value.as_u64(),
        _ => None,
    };
    seconds
        .and_then(|seconds| MaxProofLifetime::from_seconds(seconds).ok())
        .ok_or(VerifyError::ProofBounds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_bounds_is_empty_or_the_lifetime_bound_alone() {
        let seconds = |text: &str| max_lifetime(text).ok().map(MaxProofLifetime::seconds);
        assert_eq!(seconds("{}"), Some(3600));
        assert_eq!(seconds(r#"{"max_lifetime_seconds": 1}"#), Some(1));
        assert_eq!(seconds(r#"{"max_lifetime_seconds": 86400}"#), Some(86_400));
        for refused in [
            r#"{"max_lifetime_seconds": 0}"#,
            r#"{"max_lifetime_seconds": 86401}"#,
            r#"{"max_lifetime_seconds": -1}"#,
            r#"{"max_lifetime_seconds": 600.0}"#,
            r#"{"max_lifetime_seconds": "600"}"#,
            r#"{"max_lifetime_seconds": null}"#,
            r#"{"max_lifetime_seconds": 600, "other": 1}"#,
            r#"{"max_ttl_s": 600}"#,
            "[]",
            "",
        ] {
            assert!(seconds(refused).is_none(), "{refused}");
        }
    }
}
