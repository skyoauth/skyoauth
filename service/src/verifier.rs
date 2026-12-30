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
//!   ([`parse_jwk_set`], every point check) and merged by [`live_keys`]:
//!   one `kid` with two keys or algorithms, or one key under two `kid`s,
//!   anywhere among them refuses every proof. Then [`jws::verify_proof`]
//!   with the source's `exact_issuer`, `audiences` and `algorithms`, the
//!   instance's skew and the source's proof lifetime bound (IR-153).
//! - **Evidence.** [`SourceEvidence`] names what was verified under: the
//!   source and keyset revisions and the one version whose key matched,
//!   with its revision, fingerprint and window, which the finalizer checks
//!   again (the core's `finish` module). A key in several active versions is
//!   reported under the version that expires last (one that never expires
//!   first), then the lowest ID.
//!
//! Not checked here: the tenant's status and the grant (the decision core,
//! WP4), replay (WP6, WP9), and keys the signature algorithm policy blocks
//! (WP17). The refusal reasons are for logs and audit: the token endpoint
//! (WP6) answers them alike, and only [`VerifyError::Store`] as unavailable.
//!
//! Parsing a version costs point arithmetic per key, so a verifier keeps
//! what a version's stored text parsed to, a refusal included, while the
//! text is unchanged and the cache holds it. Calls that miss together
//! share one parse, which runs on the task of one of them.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex, PoisonError},
    time::SystemTime,
};

use serde_json::Value;
use tokio::sync::OnceCell;

use crate::{
    jwk::{
        Algorithm, JwkSet, KNOWN_ALGORITHMS, KeysetVersion, PublicJwk, VersionStatus, live_keys,
        parse_jwk_set, parse_stored,
    },
    jws::{
        self, ClockSkew, JwsError, MAX_TOKEN_BYTES, MaxProofLifetime, Part, ProofRules,
        VerifiedProof,
    },
    persistence::{
        PgPool,
        registry::{
            self, AssertionProfile, JsonObject, RegistryError, ReplayMode, SelectedVersion, Status,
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

/// The most parsed versions kept; past it one is dropped for a new one.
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
    /// The active versions conflict ([`live_keys`]).
    ConflictingKeys,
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
            Self::ConflictingKeys => f.write_str("the keyset's active versions conflict"),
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
    version_effective_at: SystemTime,
    version_expires_at: Option<SystemTime>,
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

    /// The start of the version's window `[effective_at, expires_at)`.
    pub fn version_effective_at(&self) -> SystemTime {
        self.version_effective_at
    }

    /// The end of the version's window; `None` for one that never expires.
    pub fn version_expires_at(&self) -> Option<SystemTime> {
        self.version_expires_at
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

/// A version's stored text and, once parsed, its keys; `None` for text that
/// does not parse.
struct Cached {
    stored: String,
    keys: OnceCell<Option<Arc<JwkSet>>>,
}

/// The parsed key versions, by version ID.
#[derive(Default)]
struct KeyCache {
    versions: Mutex<HashMap<String, Arc<Cached>>>,
}

impl KeyCache {
    /// What `parse` makes of `stored`, the text of the version `id`: the
    /// kept result, or one call of `parse` that every caller missing now
    /// waits for.
    async fn keys(
        &self,
        id: &str,
        stored: &str,
        parse: impl FnOnce(&str) -> Option<JwkSet>,
    ) -> Option<Arc<JwkSet>> {
        let cached = {
            let mut versions = self.versions.lock().unwrap_or_else(PoisonError::into_inner);
            match versions.get(id) {
                Some(cached) if cached.stored == stored => Arc::clone(cached),
                _ => {
                    // Full: one entry makes room, whichever.
                    if versions.len() >= CACHED_VERSIONS
                        && !versions.contains_key(id)
                        && let Some(evicted) = versions.keys().next().cloned()
                    {
                        versions.remove(&evicted);
                    }
                    let cached = Arc::new(Cached {
                        stored: stored.to_owned(),
                        keys: OnceCell::new(),
                    });
                    versions.insert(id.to_owned(), Arc::clone(&cached));
                    cached
                }
            }
        };
        // Parsed on the caller's task: no blocking pool that an
        // unauthenticated caller could fill. Waiting callers yield.
        cached
            .keys
            .get_or_init(|| async { parse(&cached.stored).map(Arc::new) })
            .await
            .clone()
    }
}

/// A stored set parsed in full: [`parse_stored`] first, which refuses an
/// oversized text unparsed, then every point check.
fn parse_in_full(stored: &str) -> Option<JwkSet> {
    parse_stored(stored).ok()?;
    let value: Value = serde_json::from_str(stored).ok()?;
    parse_jwk_set(&value, &KNOWN_ALGORITHMS).ok()
}

/// Verifies proofs against selected `uploaded_jwks` sources; holds the
/// parsed key versions.
#[derive(Default)]
pub struct SourceVerifier {
    cache: KeyCache,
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
    /// keyset, the token's form and header, the keyset's versions and the
    /// rest of the proof. A token over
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
        // A name this build does not know accepts nothing.
        let algorithms: Vec<Algorithm> = source
            .algorithms
            .iter()
            .flatten()
            .filter_map(|name| Algorithm::from_name(name))
            .collect();
        // Before any key is parsed: a malformed token, or one of an
        // algorithm the source does not accept, costs no point arithmetic.
        // The `kid` is matched against the parsed keys.
        jws::check_header(token, &algorithms).map_err(VerifyError::Proof)?;
        let mut active = Vec::new();
        for row in versions {
            if holds(&row, now) {
                let keys = self
                    .cache
                    .keys(&row.version.id, &row.version.public_jwks, parse_in_full)
                    .await
                    .ok_or(VerifyError::StoredData)?;
                active.push((row, keys));
            }
        }
        if active.is_empty() {
            return Err(VerifyError::NoActiveVersion);
        }
        let rules = ProofRules {
            issuer: &source.exact_issuer,
            audiences: &source.audiences,
            algorithms: &algorithms,
            skew,
            max_lifetime,
        };
        let versions: Vec<KeysetVersion<'_>> = active
            .iter()
            .map(|(row, keys)| KeysetVersion {
                id: &row.version.id,
                effective_at: row.version.effective_at,
                expires_at: row.version.expires_at,
                status: VersionStatus::Enabled,
                keys,
            })
            .collect();
        // Its error names a `kid`, so it is not kept.
        let live = live_keys(&versions, now).map_err(|_| VerifyError::ConflictingKeys)?;
        let proof = jws::verify_proof(token, live.iter().map(|live| live.key), &rules, now)
            .map_err(VerifyError::Proof)?;
        let matched =
            |key: &PublicJwk| key.kid() == proof.kid() && key.thumbprint() == proof.thumbprint();
        // The versions that hold the key that verified.
        let holders: Vec<String> = live
            .iter()
            .find(|live| matched(live.key))
            .map(|live| live.version_ids.iter().map(|id| (*id).to_owned()).collect())
            .ok_or(VerifyError::StoredData)?;
        let (row, _) = active
            .into_iter()
            .filter(|(row, _)| holders.contains(&row.version.id))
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
            version_effective_at: row.version.effective_at,
            version_expires_at: row.version.expires_at,
            replay_mode: source.replay_mode,
            assertion_profile: source.assertion_profile,
            proof,
        })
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

/// The proof lifetime bound a source's `proof_bounds` sets (IR-153): empty,
/// or holding [`MAX_LIFETIME_MEMBER`] alone, an integer from 1 to
/// [`MaxProofLifetime::CEILING_SECONDS`]; `None` for any other object.
fn lifetime_bound(members: &JsonObject) -> Option<MaxProofLifetime> {
    let seconds = match members.get(MAX_LIFETIME_MEMBER) {
        None if members.is_empty() => Some(DEFAULT_MAX_LIFETIME_SECONDS),
        Some(value) if members.len() == 1 => value.as_u64(),
        _ => None,
    };
    seconds.and_then(|seconds| MaxProofLifetime::from_seconds(seconds).ok())
}

/// Whether a source of `kind` may store `proof_bounds` (IR-153). A
/// TokenReview result carries no times to bound, so such a source holds the
/// empty object.
pub(crate) fn proof_bounds_hold(kind: TrustSourceKind, proof_bounds: &JsonObject) -> bool {
    match kind {
        TrustSourceKind::KubernetesTokenReview => proof_bounds.is_empty(),
        TrustSourceKind::OidcDiscovery | TrustSourceKind::UploadedJwks => {
            lifetime_bound(proof_bounds).is_some()
        }
    }
}

/// [`lifetime_bound`] of a source's stored `proof_bounds`.
fn max_lifetime(proof_bounds: &str) -> Result<MaxProofLifetime, VerifyError> {
    serde_json::from_str(proof_bounds)
        .ok()
        .and_then(|members| lifetime_bound(&members))
        .ok_or(VerifyError::ProofBounds)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// Calls that miss together share one parse, a refusal is kept, and a
    /// changed text is parsed again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_misses_share_one_parse() {
        static PARSES: AtomicUsize = AtomicUsize::new(0);
        fn slow(_: &str) -> Option<JwkSet> {
            PARSES.fetch_add(1, Ordering::SeqCst);
            // Long enough for the other calls to arrive.
            std::thread::sleep(std::time::Duration::from_millis(200));
            None
        }
        let cache = Arc::new(KeyCache::default());
        let calls: Vec<_> = (0..8)
            .map(|_| {
                let cache = Arc::clone(&cache);
                tokio::spawn(async move { cache.keys("v", "a", slow).await.is_none() })
            })
            .collect();
        for call in calls {
            assert!(call.await.unwrap());
        }
        assert_eq!(PARSES.load(Ordering::SeqCst), 1);
        assert!(cache.keys("v", "a", slow).await.is_none());
        assert_eq!(PARSES.load(Ordering::SeqCst), 1);
        assert!(cache.keys("v", "b", slow).await.is_none());
        assert_eq!(PARSES.load(Ordering::SeqCst), 2);
    }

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
