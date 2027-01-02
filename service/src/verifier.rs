//! The selected-source verifier for `uploaded_jwks` and `oidc_discovery`
//! trust sources (T11.4, T11.7, T24.1, T24.2): a presented proof is checked
//! against the one source the caller names, and nothing else. The token
//! route calls it.
//!
//! - **Selection.** [`SourceVerifier::verify`] takes the source's ID. The
//!   tenant, the keyset or discovery URL, the issuer, the audiences and the
//!   algorithms all come from that row. No source or key is looked for by
//!   the token's `iss` or `kid`, so no other source is ever tried after a
//!   refusal.
//! - **One snapshot.** The source and, for an `uploaded_jwks` one, its
//!   parent keyset and the keyset's enabled versions are read in one
//!   `REPEATABLE READ`, read-only transaction, which ends before any key is
//!   fetched or parsed or signature checked.
//! - **Usable.** The source is `enabled`. An `uploaded_jwks` one's parent
//!   keyset is `enabled` (identity-registry IR-052), and at least one
//!   enabled version's window `[effective_at, expires_at)` holds `now`. A
//!   window has no clock skew: it is the operator's, not the issuer's.
//! - **Fetched keys.** An `oidc_discovery` source's keys are its issuer's
//!   ([`FetchedKeys`]), asked for only once the proof's form and header
//!   pass; a verifier given none refuses such a source. Its proof is checked
//!   as below, and its evidence names no key version.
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
//! - **The core's evidence.** [`SourceEvidence::to_core`] is the evidence
//!   as the core's decision takes it, the source's tenant with it (the
//!   decision refuses evidence whose tenant is not the source row's). A
//!   value with no value of the core's type refuses
//!   ([`CoreEvidenceError`]): an empty ID or fingerprint, which no stored
//!   row has, or a time outside the core's `i64`. A key's window may start
//!   before the Unix epoch, and keeps its negative value. The claims are
//!   the proof's top-level claims whose value is a JSON string; a binding's
//!   predicates are strings (ADR-016 item 1), so a claim of another type is
//!   left out and a predicate naming it does not match.
//!
//! Not checked here: the tenant's status and the grant (the decision core,
//! WP4), replay (WP6, WP9), and keys the signature algorithm policy blocks
//! (WP17). The refusal reasons are for logs and audit: the token endpoint
//! (WP6) answers them alike, and only [`VerifyError::Store`],
//! [`VerifyError::Deadline`] and [`VerifyError::KeysUnavailable`] as
//! unavailable.
//!
//! Parsing a version costs point arithmetic per key, so a verifier keeps
//! what a version's stored text parsed to, a refusal included, while the
//! text is unchanged and the cache holds it. Calls that miss together
//! share one parse, which runs on the task of one of them.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime},
};

use serde_json::Value;
use skyoauth_core::{
    binding::Claim,
    exchange::{KeyVersion, Proof, VerifiedEvidence, VerifiedToken},
    opaque::{Microseconds, Opaque, Revision, Seconds},
};
use sqlx::{Connection as _, PgConnection, Postgres, pool::PoolConnection};
use tokio::{sync::OnceCell, time::timeout};

use crate::{
    fetched_keys::{FetchedKeys, KeySource, KeysError},
    jwk::{
        Algorithm, JwkSet, KNOWN_ALGORITHMS, KeysetVersion, PublicJwk, VersionStatus, live_keys,
        parse_jwk_set, parse_stored,
    },
    jws::{
        self, ClockSkew, JwsError, MAX_TOKEN_BYTES, MaxProofLifetime, Part, ProofRules,
        VerifiedProof,
    },
    operation::microseconds_since_epoch,
    persistence::{
        self, PgPool,
        registry::{
            self, AssertionProfile, JsonObject, RegistryError, ReplayMode, SelectedVersion, Status,
            TrustKeyset, TrustSource, TrustSourceKind, TrustSourceText,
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

/// The read's time bounds on the server, those of the finalize transaction:
/// the wait for a lock, one statement, and a pause between statements. A
/// read that passes one is [`VerifyError::Store`].
const READ_BOUNDS: &str = "SELECT set_config('lock_timeout', '2s', true), \
     set_config('statement_timeout', '3s', true), \
     set_config('idle_in_transaction_session_timeout', '3s', true)";

/// The client's deadline for the read, for replies that stop coming, which
/// the server's bounds cannot end. It is well above them: a connection that
/// passes it is closed, which frees its place in the pool, so it must not cut
/// off a read that the server still works on.
const READ_DEADLINE: Duration = Duration::from_secs(10);

/// Why a proof was not verified. No variant holds a value of the token or
/// of a key.
#[derive(Debug)]
pub enum VerifyError {
    /// No trust source has the ID.
    UnknownSource,
    /// The source is disabled.
    SourceDisabled,
    /// The source holds no uploaded keys, and none are fetched for its
    /// kind.
    NotUploadedKeys,
    /// The issuer's keys cannot be had for now (errors-retry ERR-024).
    KeysUnavailable,
    /// The issuer's destination is not allowed, or what it answered is
    /// refused.
    KeysRefused,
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
    /// The read passed the client's deadline.
    Deadline,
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
            Self::KeysUnavailable => f.write_str("the issuer's keys cannot be had"),
            Self::KeysRefused => f.write_str("the issuer's keys are refused"),
            Self::ProofBounds => f.write_str("the trust source's proof_bounds is not valid"),
            Self::KeysetDisabled => f.write_str("the trust source's keyset is disabled"),
            Self::NoActiveVersion => f.write_str("the keyset has no active version"),
            Self::ConflictingKeys => f.write_str("the keyset's active versions conflict"),
            Self::Proof(err) => write!(f, "the proof was refused: {err}"),
            Self::Store(err) => write!(f, "the trust source could not be read: {err}"),
            Self::Deadline => f.write_str("the trust source was not read in time"),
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
    /// `None` where the keys were fetched.
    version: Option<UploadedVersion>,
    replay_mode: ReplayMode,
    assertion_profile: AssertionProfile,
    proof: VerifiedProof,
}

/// The uploaded version whose key verified a proof.
#[derive(Debug, Clone)]
struct UploadedVersion {
    keyset_id: String,
    keyset_revision: i64,
    id: String,
    revision: i64,
    fingerprint: String,
    effective_at: SystemTime,
    expires_at: Option<SystemTime>,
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

    /// The keyset of [`version_id`](Self::version_id); empty where the keys
    /// were fetched, as the other texts of a version are.
    pub fn keyset_id(&self) -> &str {
        self.version.as_ref().map_or("", |v| &v.keyset_id)
    }

    pub fn keyset_revision(&self) -> Option<i64> {
        self.version.as_ref().map(|v| v.keyset_revision)
    }

    /// The uploaded version whose key verified the proof.
    pub fn version_id(&self) -> &str {
        self.version.as_ref().map_or("", |v| &v.id)
    }

    pub fn version_revision(&self) -> Option<i64> {
        self.version.as_ref().map(|v| v.revision)
    }

    pub fn version_fingerprint(&self) -> &str {
        self.version.as_ref().map_or("", |v| &v.fingerprint)
    }

    /// The start of the version's window `[effective_at, expires_at)`.
    pub fn version_effective_at(&self) -> Option<SystemTime> {
        self.version.as_ref().map(|v| v.effective_at)
    }

    /// The end of the version's window; `None` for one that never expires,
    /// and where there is no version.
    pub fn version_expires_at(&self) -> Option<SystemTime> {
        self.version.as_ref().and_then(|v| v.expires_at)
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

    /// The evidence as the core's decision takes it (see the module docs,
    /// "The core's evidence"): the source, its tenant and revision, the
    /// string claims, and a token with its `exp`, its `jti` and, for uploaded
    /// keys, the version that verified it.
    ///
    /// # Errors
    ///
    /// The first value of `tenant`, `source`, `keyset`, `version`,
    /// `fingerprint`, `exp`, `effective_at` and `expires_at`, in this order,
    /// that has no value of the core's type.
    pub fn to_core(&self) -> Result<VerifiedEvidence, CoreEvidenceError> {
        let tenant = id(&self.tenant_id, "tenant")?;
        let source = id(&self.source_id, "source")?;
        let ids = self
            .version
            .as_ref()
            .map(|v| {
                Ok((
                    id(&v.keyset_id, "keyset")?,
                    id(&v.id, "version")?,
                    id(&v.fingerprint, "fingerprint")?,
                ))
            })
            .transpose()?;
        let exp = seconds(self.proof.expires_at(), "exp")?;
        let key_version = match (&self.version, ids) {
            (Some(v), Some((keyset, id, fingerprint))) => Some(KeyVersion {
                keyset,
                keyset_revision: Revision(v.keyset_revision),
                id,
                revision: Revision(v.revision),
                fingerprint,
                effective_at: microseconds(v.effective_at, "effective_at")?,
                expires_at: v
                    .expires_at
                    .map(|end| microseconds(end, "expires_at"))
                    .transpose()?,
            }),
            _ => None,
        };
        let claims = self
            .proof
            .claims()
            .iter()
            .filter_map(|(name, value)| {
                value.as_str().map(|value| Claim {
                    name: Opaque::new(name.as_bytes().to_vec()),
                    value: Opaque::new(value.as_bytes().to_vec()),
                })
            })
            .collect();
        Ok(VerifiedEvidence {
            source,
            tenant,
            source_revision: Revision(self.source_revision),
            claims,
            proof: Proof::Token(VerifiedToken {
                exp,
                jti: self
                    .proof
                    .jti()
                    .map(|jti| Opaque::new(jti.as_bytes().to_vec())),
                key_version,
            }),
        })
    }
}

/// Why [`SourceEvidence::to_core`] made no evidence: a value, named, that
/// has no value of the core's type. It holds no value of the evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreEvidenceError {
    /// An ID or the fingerprint is empty, as no stored row's is.
    Empty(&'static str),
    /// A time is outside the core's `i64` of its unit.
    Time(&'static str),
}

impl fmt::Display for CoreEvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty(name) => write!(f, "the evidence's {name} is empty"),
            Self::Time(name) => write!(f, "the evidence's {name} is outside the core's times"),
        }
    }
}

impl std::error::Error for CoreEvidenceError {}

/// `text`, an ID named `name`, as the core's string of its kind; an empty
/// one refuses.
fn id<Kind>(text: &str, name: &'static str) -> Result<Opaque<Kind>, CoreEvidenceError> {
    if text.is_empty() {
        return Err(CoreEvidenceError::Empty(name));
    }
    Ok(Opaque::new(text.as_bytes().to_vec()))
}

/// `seconds` since the Unix epoch, the time named `name`, as the core's;
/// past `i64` refuses.
fn seconds(seconds: u64, name: &'static str) -> Result<Seconds, CoreEvidenceError> {
    i64::try_from(seconds)
        .map(Seconds)
        .map_err(|_| CoreEvidenceError::Time(name))
}

/// `time`, named `name`, in whole microseconds since the Unix epoch
/// (floored, as the registry stores a time; negative before the epoch, which
/// a key's window may be); outside `i64` refuses.
fn microseconds(time: SystemTime, name: &'static str) -> Result<Microseconds, CoreEvidenceError> {
    microseconds_since_epoch(time)
        .map(Microseconds)
        .ok_or(CoreEvidenceError::Time(name))
}

/// The rows of one snapshot.
struct Selected {
    source: TrustSourceText,
    /// The keyset and its versions; `None` for an `oidc_discovery` source.
    uploaded: Option<(TrustKeyset, Vec<SelectedVersion>)>,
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

/// Verifies proofs against selected sources; holds the parsed key versions
/// and the fetched keys.
#[derive(Default)]
pub struct SourceVerifier {
    cache: KeyCache,
    fetched: Option<FetchedKeys>,
}

impl SourceVerifier {
    /// A verifier of uploaded keys alone.
    pub fn new() -> Self {
        Self::default()
    }

    /// Also verifies `oidc_discovery` sources, with the keys of `fetched`.
    #[must_use]
    pub fn with_fetched_keys(mut self, fetched: FetchedKeys) -> Self {
        self.fetched = Some(fetched);
        self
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
        self.verify_acquired(pool.acquire(), source_id, token, now, skew)
            .await
    }

    /// [`verify`](Self::verify) on the connection `acquire` gives, which is
    /// awaited only once the token and the ID can name a row, so a caller
    /// can end the wait for it and not the read.
    pub(crate) async fn verify_acquired(
        &self,
        acquire: impl Future<Output = Result<PoolConnection<Postgres>, sqlx::Error>>,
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
            uploaded,
        } = {
            // Given back before any key is parsed.
            let mut connection = acquire.await?;
            let finished = timeout(READ_DEADLINE, read(&mut connection, source_id)).await;
            match finished {
                Ok(selected) => {
                    persistence::release(connection);
                    selected?
                }
                Err(_) => {
                    // It may be in the middle of a statement.
                    connection.close_on_drop();
                    return Err(VerifyError::Deadline);
                }
            }
        };
        let max_lifetime = max_lifetime(&proof_bounds)?;
        if uploaded
            .as_ref()
            .is_some_and(|(keyset, _)| keyset.status != Status::Enabled)
        {
            return Err(VerifyError::KeysetDisabled);
        }
        // A name this build does not know accepts nothing.
        let algorithms: Vec<Algorithm> = source
            .algorithms
            .iter()
            .flatten()
            .filter_map(|name| Algorithm::from_name(name))
            .collect();
        // Before any key is fetched or parsed: a malformed token, or one of
        // an algorithm the source does not accept, costs no request and no
        // point arithmetic. The `kid` is matched against the keys.
        let kid = jws::check_header(token, &algorithms).map_err(VerifyError::Proof)?;
        let rules = ProofRules {
            issuer: &source.exact_issuer,
            audiences: &source.audiences,
            algorithms: &algorithms,
            skew,
            max_lifetime,
        };
        let Some((keyset, versions)) = uploaded else {
            let proof = self
                .verify_fetched(&source, &kid, token, &rules, now)
                .await?;
            return Ok(SourceEvidence {
                tenant_id: source.tenant_id,
                source_id: source.id,
                source_revision: source.revision,
                version: None,
                replay_mode: source.replay_mode,
                assertion_profile: source.assertion_profile,
                proof,
            });
        };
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
            version: Some(UploadedVersion {
                keyset_id: keyset.id,
                keyset_revision: keyset.revision,
                id: row.version.id,
                revision: row.version.revision,
                fingerprint: row.fingerprint,
                effective_at: row.version.effective_at,
                expires_at: row.version.expires_at,
            }),
            replay_mode: source.replay_mode,
            assertion_profile: source.assertion_profile,
            proof,
        })
    }

    /// [`jws::verify_proof`] with the keys of `source`'s issuer.
    async fn verify_fetched(
        &self,
        source: &TrustSource,
        kid: &str,
        token: &str,
        rules: &ProofRules<'_>,
        now: SystemTime,
    ) -> Result<VerifiedProof, VerifyError> {
        let fetched = self.fetched.as_ref().ok_or(VerifyError::NotUploadedKeys)?;
        // The schema holds that such a source has one.
        let discovery_url = source
            .discovery_url
            .clone()
            .ok_or(VerifyError::StoredData)?;
        let asked = KeySource {
            id: source.id.clone(),
            revision: source.revision,
            exact_issuer: source.exact_issuer.clone(),
            discovery_url,
        };
        let keys = fetched.keys(&asked, kid).await.map_err(|err| match err {
            KeysError::Unavailable => VerifyError::KeysUnavailable,
            KeysError::Refused => VerifyError::KeysRefused,
        })?;
        jws::verify_proof(token, keys.keys(), rules, now).map_err(VerifyError::Proof)
    }
}

/// The rows the verification of `source_id` reads, in one snapshot; the
/// source is refused here when it is absent, disabled or of another kind,
/// before anything else is read. The server bounds each statement and wait
/// ([`READ_BOUNDS`]).
///
/// Not to be cancelled by a caller that bounds its connections: dropped in
/// a statement, the connection is pinged before its pool takes it back, and
/// the statement goes on until then.
async fn read(connection: &mut PgConnection, source_id: &str) -> Result<Selected, VerifyError> {
    let mut snapshot = connection.begin_with(BEGIN_SNAPSHOT).await?;
    sqlx::query(READ_BOUNDS).execute(&mut *snapshot).await?;
    let source = registry::read_selected_source(&mut *snapshot, source_id)
        .await?
        .ok_or(VerifyError::UnknownSource)?;
    let row = &source.source;
    if row.status != Status::Enabled {
        return Err(VerifyError::SourceDisabled);
    }
    let uploaded = match (row.kind, &row.jwks_keyset_id) {
        (TrustSourceKind::OidcDiscovery, _) => None,
        (TrustSourceKind::UploadedJwks, Some(keyset_id)) => {
            let keyset =
                match registry::get_trust_keyset(&mut *snapshot, &row.tenant_id, keyset_id).await {
                    Err(RegistryError::NotFound) => return Err(VerifyError::StoredData),
                    keyset => keyset?,
                };
            let versions =
                registry::read_selected_versions(&mut *snapshot, &row.tenant_id, keyset_id).await?;
            Some((keyset, versions))
        }
        _ => return Err(VerifyError::NotUploadedKeys),
    };
    snapshot.commit().await?;
    Ok(Selected { source, uploaded })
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

    use serde_json::json;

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

    /// The verification time: 2027-01-15T08:00:00Z.
    const NOW: u64 = 1_800_000_000;

    /// A proof that `jws::verify_proof` accepted, with `claims` besides
    /// `iss`, `aud`, `iat` and `exp`; `exp` is `NOW` plus 300.
    fn verified(claims: &[(&str, Value)]) -> VerifiedProof {
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

        use crate::jwk::base64url::encode;

        let pair = Ed25519KeyPair::generate().unwrap();
        let set = json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1",
                                   "x": encode(pair.public_key().as_ref())}]});
        let keys = parse_jwk_set(&set, &KNOWN_ALGORITHMS).unwrap();
        let mut payload = json!({"iss": "https://issuer.example", "aud": "https://skyoauth.example",
                                 "iat": NOW, "exp": NOW + 300});
        for (name, value) in claims {
            payload[*name] = value.clone();
        }
        let header = json!({"alg": "EdDSA", "kid": "k1"}).to_string();
        let input = format!(
            "{}.{}",
            encode(header.as_bytes()),
            encode(payload.to_string().as_bytes())
        );
        let token = format!("{input}.{}", encode(pair.sign(input.as_bytes()).as_ref()));
        let audiences = ["https://skyoauth.example".to_owned()];
        let rules = ProofRules {
            issuer: "https://issuer.example",
            audiences: &audiences,
            algorithms: &KNOWN_ALGORITHMS,
            skew: ClockSkew::DEFAULT,
            max_lifetime: MaxProofLifetime::from_seconds(3600).unwrap(),
        };
        let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(NOW);
        jws::verify_proof(&token, keys.keys(), &rules, now).unwrap()
    }

    /// Evidence of tenant `ten_a`'s source `src_1` at revision 3, verified
    /// by version `ver_1` (revision 5, fingerprint `fp_1`) of keyset `ks_1`
    /// (revision 4), whose window is `[1_700_000_000.000_001 s, 1_900_000_000
    /// s)`.
    fn source_evidence(proof: VerifiedProof) -> SourceEvidence {
        let at = |micros| std::time::UNIX_EPOCH + std::time::Duration::from_micros(micros);
        SourceEvidence {
            tenant_id: "ten_a".into(),
            source_id: "src_1".into(),
            source_revision: 3,
            version: Some(UploadedVersion {
                keyset_id: "ks_1".into(),
                keyset_revision: 4,
                id: "ver_1".into(),
                revision: 5,
                fingerprint: "fp_1".into(),
                effective_at: at(1_700_000_000_000_001),
                expires_at: Some(at(1_900_000_000_000_000)),
            }),
            replay_mode: ReplayMode::Reusable,
            assertion_profile: AssertionProfile::ReusableJwt,
            proof,
        }
    }

    /// The claims as name and value text, sorted by name.
    fn claim_texts(evidence: &VerifiedEvidence) -> Vec<(String, String)> {
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        let mut claims: Vec<_> = evidence
            .claims
            .iter()
            .map(|claim| (text(&claim.name.bytes), text(&claim.value.bytes)))
            .collect();
        claims.sort();
        claims
    }

    /// Every member reaches the core: the tenant, the source and its
    /// revision, the string claims alone, and a token with its `exp`, its
    /// `jti` and the key version, its window in microseconds.
    #[test]
    fn the_core_evidence_holds_the_tenant_source_claims_and_key_version() {
        let core = source_evidence(verified(&[
            ("sub", json!("repo:acme/app")),
            ("jti", json!("tok_1")),
            ("repository_id", json!("123456")),
            ("run_number", json!(7)),
            ("environment", json!({"name": "production"})),
            ("groups", json!(["a"])),
            ("actor", Value::Null),
        ]))
        .to_core()
        .unwrap();
        assert_eq!(core.tenant.bytes, b"ten_a");
        assert_eq!(core.source.bytes, b"src_1");
        assert_eq!(core.source_revision.0, 3);
        let pairs = |list: &[(&str, &str)]| -> Vec<(String, String)> {
            list.iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect()
        };
        assert_eq!(
            claim_texts(&core),
            pairs(&[
                ("aud", "https://skyoauth.example"),
                ("iss", "https://issuer.example"),
                ("jti", "tok_1"),
                ("repository_id", "123456"),
                ("sub", "repo:acme/app"),
            ])
        );
        let Proof::Token(token) = &core.proof else {
            panic!("an uploaded key's evidence is a token");
        };
        assert_eq!(token.exp.0, 1_800_000_300);
        assert_eq!(
            token.jti.as_ref().map(|jti| jti.bytes.clone()),
            Some(b"tok_1".to_vec())
        );
        let version = token.key_version.as_ref().unwrap();
        assert_eq!(
            (
                version.keyset.bytes.as_slice(),
                version.keyset_revision.0,
                version.id.bytes.as_slice(),
                version.revision.0,
                version.fingerprint.bytes.as_slice(),
                version.effective_at.0,
                version.expires_at.as_ref().map(|end| end.0),
            ),
            (
                &b"ks_1"[..],
                4,
                &b"ver_1"[..],
                5,
                &b"fp_1"[..],
                1_700_000_000_000_001,
                Some(1_900_000_000_000_000),
            )
        );

        // No `jti`, and a version that never expires.
        let mut never = source_evidence(verified(&[]));
        version_of(&mut never).expires_at = None;
        let core = never.to_core().unwrap();
        let Proof::Token(token) = &core.proof else {
            panic!("an uploaded key's evidence is a token");
        };
        assert!(token.jti.is_none());
        assert!(token.key_version.as_ref().unwrap().expires_at.is_none());
        // The epoch itself is a time of the core.
        let mut epoch = source_evidence(verified(&[]));
        version_of(&mut epoch).effective_at = std::time::UNIX_EPOCH;
        let core = epoch.to_core().unwrap();
        let Proof::Token(token) = &core.proof else {
            panic!("an uploaded key's evidence is a token");
        };
        assert_eq!(token.key_version.as_ref().unwrap().effective_at.0, 0);
        // Fetched keys have no version.
        let mut fetched = source_evidence(verified(&[]));
        fetched.version = None;
        let core = fetched.to_core().unwrap();
        let Proof::Token(token) = &core.proof else {
            panic!("a fetched key's evidence is a token");
        };
        assert!(token.key_version.is_none());
    }

    fn version_of(evidence: &mut SourceEvidence) -> &mut UploadedVersion {
        evidence.version.as_mut().unwrap()
    }

    /// A value with no value of the core's type refuses, naming it: an
    /// empty ID or fingerprint, and a time past the core's `i64`. A time
    /// before the epoch keeps its sign.
    #[test]
    fn evidence_the_core_cannot_hold_refuses() {
        use std::time::{Duration, UNIX_EPOCH};

        /// A change to the evidence.
        type Change = fn(&mut SourceEvidence);

        let proof = verified(&[]);
        let refused: [(Change, CoreEvidenceError); 7] = [
            (|e| e.tenant_id.clear(), CoreEvidenceError::Empty("tenant")),
            (|e| e.source_id.clear(), CoreEvidenceError::Empty("source")),
            (
                |e| version_of(e).keyset_id.clear(),
                CoreEvidenceError::Empty("keyset"),
            ),
            (
                |e| version_of(e).id.clear(),
                CoreEvidenceError::Empty("version"),
            ),
            (
                |e| version_of(e).fingerprint.clear(),
                CoreEvidenceError::Empty("fingerprint"),
            ),
            (
                // Past `i64::MAX` microseconds.
                |e| {
                    version_of(e).effective_at =
                        UNIX_EPOCH + Duration::from_secs(9_300_000_000_000);
                },
                CoreEvidenceError::Time("effective_at"),
            ),
            (
                |e| {
                    version_of(e).expires_at =
                        Some(UNIX_EPOCH + Duration::from_secs(9_300_000_000_000));
                },
                CoreEvidenceError::Time("expires_at"),
            ),
        ];
        for (at, (change, expected)) in refused.into_iter().enumerate() {
            let mut evidence = source_evidence(proof.clone());
            change(&mut evidence);
            let err = evidence.to_core().err();
            assert_eq!(err, Some(expected), "change {at}");
        }
        // A window from before the epoch keeps its signed start.
        let mut early = source_evidence(proof.clone());
        version_of(&mut early).effective_at = UNIX_EPOCH - Duration::from_micros(1);
        version_of(&mut early).expires_at = None;
        let core = early.to_core().unwrap();
        let Proof::Token(token) = core.proof else {
            panic!("a token");
        };
        let version = token.key_version.unwrap();
        assert_eq!(version.effective_at.0, -1);
        assert!(version.expires_at.is_none());
        // The first value refuses: the tenant before the times.
        let mut both = source_evidence(proof);
        both.tenant_id.clear();
        version_of(&mut both).effective_at = UNIX_EPOCH + Duration::from_secs(9_300_000_000_000);
        assert_eq!(
            both.to_core().err(),
            Some(CoreEvidenceError::Empty("tenant"))
        );
        // An `exp` past `i64`, which the verifier never accepts.
        assert_eq!(
            seconds(1_800_000_300, "exp").map(|exp| exp.0),
            Ok(1_800_000_300)
        );
        assert_eq!(
            seconds(u64::MAX, "exp").err(),
            Some(CoreEvidenceError::Time("exp"))
        );
        assert_eq!(
            CoreEvidenceError::Time("exp").to_string(),
            "the evidence's exp is outside the core's times"
        );
        assert_eq!(
            CoreEvidenceError::Empty("tenant").to_string(),
            "the evidence's tenant is empty"
        );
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
