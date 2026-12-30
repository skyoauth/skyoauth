//! The replay digest keys of single-use proofs (M2 WP1; the M2 decision
//! record, U4; ADR-016 items 6 and 7; T21.8): the HMAC-SHA-256 keys, with
//! versioned IDs, under which the service digests a consumed proof into
//! `consumed_assertion.replay_key_digest`, read once at start from the JSON
//! file [`REPLAY_KEYS_FILE_VAR`] names ([`ReplayKeys::from_lookup`]).
//!
//! The file names one current key and at most [`MAX_RETIRING_KEYS`]
//! retiring ones, each with its version ID and the absolute path of a file
//! holding the key's raw bytes:
//!
//! ```json
//! {
//!   "max_proof_ttl_seconds": 3600,
//!   "current": {"version": "r2", "key_file": "/run/skyoauth/replay/r2.key"},
//!   "retiring": [
//!     {"version": "r1", "key_file": "/run/skyoauth/replay/r1.key", "cutover_at": 1798761600}
//!   ]
//! }
//! ```
//!
//! A retiring key drains until `drain_until = cutover_at +
//! max_proof_ttl_seconds + 240` seconds after the Unix epoch, 240 s being
//! twice the clock-skew ceiling of 120 s (lifetimes, OQ-LT-16; twice
//! until a skew setting exists, since a proof is accepted while `iat` is
//! the skew ahead and until `exp` is the skew behind, so for its lifetime
//! plus both after it was first consumed): the drain rule of the migrations README ("keep replay detection
//! across digest-key rotation with a drain deadline"). While it drains, a
//! consumption writes a row under it too, its `retain_until` capped at
//! `drain_until`; from `drain_until` on, nothing is written under it
//! ([`ReplayKeys::keys_at`]). A drain that has already ended is not a
//! refusal: the server logs a WARN, and the key may be removed from the
//! file.
//!
//! A proof's lifetime is `exp − iat`, `iat` required: the writer of
//! single-use proofs (M2 WP9) must refuse a proof without `iat` or with a
//! lifetime longer than [`ReplayKeys::max_proof_ttl`], since a drain is
//! only as long as that. No two entries may hold the same key, whose
//! digests of one proof would be one row twice
//! ([`ReplayKeysError::DuplicateKey`]), and a `cutover_at` more than 30
//! days ahead is refused, being far more likely a mistake (milliseconds,
//! say) than a plan.
//!
//! What the service cannot check, and the deployment must keep:
//!
//! - `cutover_at` is no earlier than the stop of the last replica that
//!   wrote only the old key (a later value, one in the future included, is
//!   safe: it only lengthens the drain);
//! - a version ID is never reused with other key bytes, and a retiring key
//!   is not dropped from the file before its drain ends;
//! - `max_proof_ttl_seconds` is not lowered while a key drains, and a
//!   cutover uses a lower value only once the old value plus 240 s has
//!   passed since the last replica with the old value stopped;
//! - every replica's files agree (the same versions, bytes, `cutover_at`
//!   and `max_proof_ttl_seconds`).
//!
//! These keys are separate from the session and token hash keys
//! (OQ-ADR003-1). They are never stored in the database or exported (U4).
//!
//! Nothing consumes a single-use proof yet (WP9): this module gives that
//! writer the keyed digest of given bytes under each key
//! ([`ReplayKey::digest`]) and the keys a consumption at a given time
//! writes and checks under ([`ReplayKeys::keys_at`]); the message it
//! digests, over `(tenant, source, issuer, jti)`, is that writer's.
//!
//! # Secrets
//!
//! An error names the variable, and a key by its place in the file (the
//! current key, or the retiring key's position in the list), never a
//! value, a path or key material; `Debug` shows counts and the proof
//! lifetime only. A key's bytes are held only inside its
//! [`aws_lc_rs::hmac::Key`], whose context the crate cleans up when it is
//! dropped; the one buffer the key file is read into, allocated at its
//! bound, is overwritten with zeros once the key is built, best effort
//! (`zeroize` is no dependency).

use std::{
    ffi::OsString,
    fmt,
    marker::PhantomData,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::hmac;
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};

use crate::config_file::{MAX_FILE_SIZE, read_regular_file, read_secret_file};
use crate::persistence::registry::MAX_ASSERTION_SET;

/// Environment variable holding the absolute path of the replay digest
/// keys' JSON file. Unset or empty: no replay digest keys, which is allowed
/// while nothing consumes a single-use proof.
pub const REPLAY_KEYS_FILE_VAR: &str = "SKYOAUTH_REPLAY_KEYS_FILE";

/// The most retiring keys the file may name: a consumption writes one row
/// per key ([`ReplayKeys::keys_at`]), the current key's and one per
/// draining key, and `consume_assertion_set` takes at most
/// [`MAX_ASSERTION_SET`] rows.
pub const MAX_RETIRING_KEYS: usize = MAX_ASSERTION_SET - 1;

/// `max_proof_ttl_seconds` when the file does not set it.
const DEFAULT_MAX_PROOF_TTL_SECONDS: u64 = 3600;
/// The bounds of `max_proof_ttl_seconds`.
const MAX_PROOF_TTL_SECONDS: std::ops::RangeInclusive<u64> = 60..=86_400;
/// Added to every drain: the clock-skew ceiling of 120 s (lifetimes,
/// OQ-LT-16) twice, the skew by which a proof's `iat` may be ahead and the
/// skew its `exp` may be behind (see the module docs), until a skew setting
/// exists.
const DRAIN_SKEW_SECONDS: u64 = 2 * 120;
/// The bounds of a key file's length, in bytes: at least the HMAC-SHA-256
/// output, at most its block (a longer key would be hashed first).
const KEY_LENGTH: std::ops::RangeInclusive<usize> = 32..=64;
/// The longest version ID.
const MAX_VERSION_LENGTH: usize = 64;
/// The furthest ahead of the start a `cutover_at` may be, 30 days.
const MAX_CUTOVER_AHEAD_SECONDS: u64 = 30 * 86_400;
/// What each key digests at the start, so that two entries of one key show.
const PROBE: &[u8] = b"skyoauth replay key probe";

/// A key's place in the file, which an error names instead of its version
/// or path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPosition {
    /// The `current` key.
    Current,
    /// The retiring key at this position of the `retiring` list, from 1.
    Retiring(usize),
}

impl fmt::Display for KeyPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Current => f.write_str("the current key"),
            Self::Retiring(position) => write!(f, "retiring key {position}"),
        }
    }
}

/// A replay digest key configuration error. Messages name the variable and
/// a key's [`KeyPosition`], never a value, a path or key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayKeysError {
    /// [`REPLAY_KEYS_FILE_VAR`] is not an absolute path.
    NotAbsolute,
    /// The file it names cannot be read or is not a regular file.
    Unreadable,
    /// The file it names is empty.
    Empty,
    /// The file it names is larger than 1 MiB.
    TooLarge,
    /// The file is not one JSON object of the expected members: a member
    /// unknown, repeated, missing or of the wrong type (a negative or
    /// fractional number, or `null`, included), or text after it.
    InvalidJson,
    /// `max_proof_ttl_seconds` is outside 60 to 86400.
    MaxProofTtlOutOfRange,
    /// The key's version is not 1 to 64 characters of `A`-`Z`, `a`-`z`,
    /// `0`-`9`, `.`, `_` and `-`.
    InvalidVersion(KeyPosition),
    /// The key's version is that of an earlier key (the current key first,
    /// then `retiring` in order).
    DuplicateVersion(KeyPosition),
    /// More than [`MAX_RETIRING_KEYS`] retiring keys.
    TooManyRetiring,
    /// The key's `key_file` is not an absolute path.
    KeyFileNotAbsolute(KeyPosition),
    /// The key's file cannot be read or is not a regular file.
    KeyFileUnreadable(KeyPosition),
    /// The key's file does not hold 32 to 64 bytes.
    KeyLength(KeyPosition),
    /// The key is that of an earlier entry: the same bytes, or bytes that
    /// differ only in trailing zeros (one HMAC key).
    DuplicateKey(KeyPosition),
    /// The retiring key's `cutover_at` is more than 30 days ahead.
    CutoverTooFar(KeyPosition),
}

impl fmt::Display for ReplayKeysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const VAR: &str = REPLAY_KEYS_FILE_VAR;
        match self {
            Self::NotAbsolute => write!(f, "{VAR} must be an absolute path"),
            Self::Unreadable => write!(
                f,
                "the file named by {VAR} cannot be read or is not a regular file"
            ),
            Self::Empty => write!(f, "the file named by {VAR} is empty"),
            Self::TooLarge => write!(f, "the file named by {VAR} is larger than 1 MiB"),
            Self::InvalidJson => write!(
                f,
                "the file named by {VAR} must be one JSON object with the member current \
                 (an object of version and key_file) and optionally max_proof_ttl_seconds \
                 (a whole number) and retiring (an array of objects of version, key_file \
                 and cutover_at, a whole number of seconds since the Unix epoch), each \
                 member once and no other"
            ),
            Self::MaxProofTtlOutOfRange => write!(
                f,
                "max_proof_ttl_seconds in the file named by {VAR} must be from {} to {}",
                MAX_PROOF_TTL_SECONDS.start(),
                MAX_PROOF_TTL_SECONDS.end()
            ),
            Self::InvalidVersion(key) => write!(
                f,
                "the version of {key} in the file named by {VAR} must be 1 to \
                 {MAX_VERSION_LENGTH} characters of A-Z, a-z, 0-9, '.', '_' and '-'"
            ),
            Self::DuplicateVersion(key) => write!(
                f,
                "the version of {key} in the file named by {VAR} is that of a key before it"
            ),
            Self::TooManyRetiring => write!(
                f,
                "the file named by {VAR} names more than {MAX_RETIRING_KEYS} retiring keys"
            ),
            Self::KeyFileNotAbsolute(key) => write!(
                f,
                "the key_file of {key} in the file named by {VAR} must be an absolute path"
            ),
            Self::KeyFileUnreadable(key) => write!(
                f,
                "the key file of {key} in the file named by {VAR} cannot be read or is not \
                 a regular file"
            ),
            Self::KeyLength(key) => write!(
                f,
                "the key file of {key} in the file named by {VAR} must hold {} to {} bytes \
                 (its raw bytes are the key, a trailing newline included)",
                KEY_LENGTH.start(),
                KEY_LENGTH.end()
            ),
            Self::DuplicateKey(key) => write!(
                f,
                "{key} in the file named by {VAR} is the same key as one before it (bytes \
                 that differ only in trailing zeros are one key)"
            ),
            Self::CutoverTooFar(key) => write!(
                f,
                "the cutover_at of {key} in the file named by {VAR} is more than 30 days \
                 ahead (it is in seconds since the Unix epoch)"
            ),
        }
    }
}

impl std::error::Error for ReplayKeysError {}

/// The file's members ([`ReplayKeysError::InvalidJson`] for any other).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileEntries {
    #[serde(default = "default_max_proof_ttl")]
    max_proof_ttl_seconds: u64,
    #[serde(deserialize_with = "object")]
    current: CurrentEntry,
    #[serde(default, deserialize_with = "objects")]
    retiring: Vec<RetiringEntry>,
}

fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(deserializer: D) -> Result<T, D::Error> {
    Object::deserialize(deserializer).map(|Object(value)| value)
}

fn objects<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Vec<T>, D::Error> {
    let objects = Vec::<Object<T>>::deserialize(deserializer)?;
    Ok(objects.into_iter().map(|Object(value)| value).collect())
}

/// A `T` read from a JSON object only: a derived `Deserialize` alone would
/// also take the array of its members' values, in declaration order.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = T;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map))
            }
        }

        deserializer
            .deserialize_map(ObjectVisitor(PhantomData))
            .map(Object)
    }
}

fn default_max_proof_ttl() -> u64 {
    DEFAULT_MAX_PROOF_TTL_SECONDS
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CurrentEntry {
    version: String,
    key_file: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetiringEntry {
    version: String,
    key_file: String,
    cutover_at: u64,
}

/// One replay digest key: its version ID and its HMAC-SHA-256 key.
///
/// `Debug` shows neither.
pub struct ReplayKey {
    version: String,
    key: hmac::Key,
}

impl fmt::Debug for ReplayKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplayKey").finish_non_exhaustive()
    }
}

impl ReplayKey {
    /// The key of `bytes` under `version`. The caller checked both.
    fn new(version: String, bytes: &[u8]) -> Self {
        Self {
            version,
            key: hmac::Key::new(hmac::HMAC_SHA256, bytes),
        }
    }

    /// The version ID, `consumed_assertion.digest_key_version` of a row
    /// digested under this key.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The HMAC-SHA-256 of `message` under this key: 32 bytes, within the
    /// 32 to 64 bytes `consumed_assertion.replay_key_digest` holds.
    pub fn digest(&self, message: &[u8]) -> [u8; 32] {
        let tag = hmac::sign(&self.key, message);
        let mut digest = [0; 32];
        digest.copy_from_slice(tag.as_ref());
        digest
    }
}

/// A retiring key and the end of its drain.
///
/// `Debug` shows neither.
pub struct RetiringKey {
    key: ReplayKey,
    drain_until: SystemTime,
}

impl fmt::Debug for RetiringKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetiringKey").finish_non_exhaustive()
    }
}

impl RetiringKey {
    /// The key.
    pub fn key(&self) -> &ReplayKey {
        &self.key
    }

    /// `cutover_at + max_proof_ttl_seconds + 240` seconds after the Unix
    /// epoch: a consumption before it writes a row under this key too, one
    /// at or after it does not.
    pub fn drain_until(&self) -> SystemTime {
        self.drain_until
    }
}

/// The validated replay digest keys: the current key and the retiring
/// keys, in the file's order.
///
/// `Debug` shows `max_proof_ttl_seconds` and the number of retiring keys,
/// never a version, a path, a time or key material.
pub struct ReplayKeys {
    max_proof_ttl_seconds: u64,
    current: ReplayKey,
    retiring: Vec<RetiringKey>,
}

impl fmt::Debug for ReplayKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplayKeys")
            .field("max_proof_ttl_seconds", &self.max_proof_ttl_seconds)
            .field("retiring", &self.retiring.len())
            .finish_non_exhaustive()
    }
}

impl ReplayKeys {
    /// Reads the configuration through `lookup`, which maps a variable name
    /// to its value (an empty value counts as unset), and the files it
    /// names from the file system, once each; the reads block, so call it
    /// before serving or off the runtime's workers.
    ///
    /// `Ok(None)`: [`REPLAY_KEYS_FILE_VAR`] is not set.
    ///
    /// # Errors
    ///
    /// A [`ReplayKeysError`] naming the variable, never its value: a path
    /// that is not absolute, a file that cannot be read or breaks the rules
    /// of the module documentation, or a key file that cannot be read or
    /// does not hold 32 to 64 bytes. The file's members are all checked
    /// before any key file is read.
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Option<Self>, ReplayKeysError> {
        Self::from_lookup_with(lookup, SystemTime::now(), read_regular_file, |path| {
            read_secret_file(path, *KEY_LENGTH.end())
        })
    }

    /// [`ReplayKeys::from_lookup`] with the time and the readers of the
    /// keys file and of a key file passed in: `None` from a reader means
    /// the file cannot be read (a reader returns at most one byte more than
    /// the file's bound).
    fn from_lookup_with(
        lookup: impl Fn(&str) -> Option<OsString>,
        now: SystemTime,
        read: impl Fn(&Path) -> Option<Vec<u8>>,
        read_key: impl Fn(&Path) -> Option<Vec<u8>>,
    ) -> Result<Option<Self>, ReplayKeysError> {
        let Some(path) = lookup(REPLAY_KEYS_FILE_VAR).filter(|value| !value.is_empty()) else {
            return Ok(None);
        };
        let path = Path::new(&path);
        if !path.is_absolute() {
            return Err(ReplayKeysError::NotAbsolute);
        }
        let json = read(path).ok_or(ReplayKeysError::Unreadable)?;
        if json.len() as u64 > MAX_FILE_SIZE {
            return Err(ReplayKeysError::TooLarge);
        }
        if json.is_empty() {
            return Err(ReplayKeysError::Empty);
        }
        let Object(entries) = serde_json::from_slice::<Object<FileEntries>>(&json)
            .map_err(|_| ReplayKeysError::InvalidJson)?;

        let ttl = entries.max_proof_ttl_seconds;
        if !MAX_PROOF_TTL_SECONDS.contains(&ttl) {
            return Err(ReplayKeysError::MaxProofTtlOutOfRange);
        }
        if entries.retiring.len() > MAX_RETIRING_KEYS {
            return Err(ReplayKeysError::TooManyRetiring);
        }
        let keys = std::iter::once((
            KeyPosition::Current,
            &entries.current.version,
            &entries.current.key_file,
        ))
        .chain(entries.retiring.iter().enumerate().map(|(index, entry)| {
            (
                KeyPosition::Retiring(index + 1),
                &entry.version,
                &entry.key_file,
            )
        }));
        let mut versions = Vec::with_capacity(1 + entries.retiring.len());
        for (position, version, key_file) in keys {
            if !is_valid_version(version) {
                return Err(ReplayKeysError::InvalidVersion(position));
            }
            if versions.contains(&version) {
                return Err(ReplayKeysError::DuplicateVersion(position));
            }
            versions.push(version);
            if !Path::new(key_file).is_absolute() {
                return Err(ReplayKeysError::KeyFileNotAbsolute(position));
            }
        }
        let latest = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs())
            .saturating_add(MAX_CUTOVER_AHEAD_SECONDS);
        let drains = entries
            .retiring
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                (entry.cutover_at <= latest)
                    .then(|| drain_until(entry.cutover_at, ttl))
                    .flatten()
                    .ok_or(ReplayKeysError::CutoverTooFar(KeyPosition::Retiring(
                        index + 1,
                    )))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let current = key(
            KeyPosition::Current,
            entries.current.version,
            &entries.current.key_file,
            &read_key,
        )?;
        let retiring = entries
            .retiring
            .into_iter()
            .zip(drains)
            .enumerate()
            .map(|(index, (entry, drain_until))| {
                let position = KeyPosition::Retiring(index + 1);
                Ok(RetiringKey {
                    key: key(position, entry.version, &entry.key_file, &read_key)?,
                    drain_until,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut probes = vec![current.digest(PROBE)];
        for (index, retiring) in retiring.iter().enumerate() {
            let probe = retiring.key.digest(PROBE);
            if probes.contains(&probe) {
                return Err(ReplayKeysError::DuplicateKey(KeyPosition::Retiring(
                    index + 1,
                )));
            }
            probes.push(probe);
        }
        Ok(Some(Self {
            max_proof_ttl_seconds: ttl,
            current,
            retiring,
        }))
    }

    /// The longest lifetime of a proof that may be consumed
    /// (`max_proof_ttl_seconds`), a lifetime being `exp − iat`: the writer
    /// of single-use proofs refuses a longer one, since a drain is only as
    /// long as this.
    pub fn max_proof_ttl(&self) -> Duration {
        Duration::from_secs(self.max_proof_ttl_seconds)
    }

    /// The current key, under which every consumption writes.
    pub fn current(&self) -> &ReplayKey {
        &self.current
    }

    /// The retiring keys, in the file's order, their drains ended or not.
    pub fn retiring(&self) -> &[RetiringKey] {
        &self.retiring
    }

    /// The keys a consumption at `at` writes a row under, and so checks:
    /// the current key first, with no cap (`None`: the row keeps the
    /// proof's full `retain_until`), then each retiring key whose drain
    /// has not ended at `at` (`at < drain_until`), in the file's order,
    /// with its `drain_until` as the cap of the row's `retain_until`. At
    /// most [`MAX_ASSERTION_SET`] keys.
    pub fn keys_at(
        &self,
        at: SystemTime,
    ) -> impl Iterator<Item = (&ReplayKey, Option<SystemTime>)> {
        std::iter::once((&self.current, None)).chain(
            self.retiring
                .iter()
                .filter(move |retiring| at < retiring.drain_until)
                .map(|retiring| (&retiring.key, Some(retiring.drain_until))),
        )
    }
}

/// Whether `version` is 1 to [`MAX_VERSION_LENGTH`] characters of `A`-`Z`,
/// `a`-`z`, `0`-`9`, `.`, `_` and `-`.
fn is_valid_version(version: &str) -> bool {
    (1..=MAX_VERSION_LENGTH).contains(&version.len())
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// `cutover_at + max_proof_ttl_seconds + 240` seconds after the Unix epoch,
/// or `None` when it overflows or the system clock cannot represent it.
fn drain_until(cutover_at: u64, max_proof_ttl_seconds: u64) -> Option<SystemTime> {
    let seconds = cutover_at
        .checked_add(max_proof_ttl_seconds)?
        .checked_add(DRAIN_SKEW_SECONDS)?;
    UNIX_EPOCH.checked_add(Duration::from_secs(seconds))
}

/// The key of the file at `key_file` under `version`, read by `read`.
fn key(
    position: KeyPosition,
    version: String,
    key_file: &str,
    read: impl Fn(&Path) -> Option<Vec<u8>>,
) -> Result<ReplayKey, ReplayKeysError> {
    let mut bytes =
        read(Path::new(key_file)).ok_or(ReplayKeysError::KeyFileUnreadable(position))?;
    key_of(position, version, &mut bytes)
}

/// The key of `bytes` under `version`, when they are 32 to 64 bytes. The
/// bytes are overwritten with zeros either way, once the key is built
/// (best effort: see the module documentation, "Secrets").
fn key_of(
    position: KeyPosition,
    version: String,
    bytes: &mut [u8],
) -> Result<ReplayKey, ReplayKeysError> {
    let key = KEY_LENGTH
        .contains(&bytes.len())
        .then(|| ReplayKey::new(version, bytes));
    bytes.fill(0);
    std::hint::black_box(&bytes);
    key.ok_or(ReplayKeysError::KeyLength(position))
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, path::PathBuf};

    use super::*;

    /// The directory of the test files: absolute paths only, read through
    /// [`Files::read`].
    const DIR: &str = "/run/skyoauth-markerdir";

    /// A key file's bytes: `fill` repeated `len` times.
    fn bytes(fill: u8, len: usize) -> Vec<u8> {
        vec![fill; len]
    }

    /// The files of one test, by path.
    #[derive(Default)]
    struct Files(HashMap<PathBuf, Vec<u8>>);

    impl Files {
        fn with(mut self, name: &str, contents: impl Into<Vec<u8>>) -> Self {
            self.0.insert(Path::new(DIR).join(name), contents.into());
            self
        }

        fn read(&self, path: &Path) -> Option<Vec<u8>> {
            self.0.get(path).cloned()
        }

        /// The keys of `json`, written as `keys.json`, with the key files
        /// already given.
        fn parse(self, json: &str) -> Result<Option<ReplayKeys>, ReplayKeysError> {
            let files = self.with("keys.json", json);
            let var = OsString::from(format!("{DIR}/keys.json"));
            ReplayKeys::from_lookup_with(
                |name| (name == REPLAY_KEYS_FILE_VAR).then(|| var.clone()),
                at(NOW),
                |path| files.read(path),
                |path| files.read(path),
            )
        }
    }

    /// The time the tests read the keys at.
    const NOW: u64 = 1_798_761_600;

    // Mutants: one key under two versions taken (every consumption would
    // then fail on two rows of one digest), and keys that HMAC pads alike.
    #[test]
    fn two_entries_of_one_key_are_refused() {
        let json = config(serde_json::json!({
            "current": {"version": "r3", "key_file": file("a.key")},
            "retiring": [
                {"version": "r2", "key_file": file("b.key"), "cutover_at": 5},
                {"version": "r1", "key_file": file("c.key"), "cutover_at": 5},
            ],
        }));
        let padded = [bytes(0x11, 32), vec![0]].concat();
        for (b, c, position) in [
            (bytes(0x11, 32), bytes(0x33, 32), 1),
            (bytes(0x22, 32), bytes(0x11, 32), 2),
            (bytes(0x22, 32), bytes(0x22, 32), 2),
            (bytes(0x22, 32), padded, 2),
        ] {
            let files = Files::default()
                .with("a.key", bytes(0x11, 32))
                .with("b.key", b)
                .with("c.key", c);
            assert_eq!(
                files.parse(&json).unwrap_err(),
                ReplayKeysError::DuplicateKey(KeyPosition::Retiring(position))
            );
        }
    }

    // Mutants: no bound on a cutover ahead of the start, or the bound off by
    // one.
    #[test]
    fn a_cutover_more_than_thirty_days_ahead_is_refused() {
        for (cutover_at, taken) in [
            (NOW + 30 * 86_400, true),
            (NOW + 30 * 86_400 + 1, false),
            (NOW * 1000, false),
        ] {
            let parsed = key_files().parse(&full(cutover_at));
            match taken {
                true => assert!(parsed.unwrap().is_some()),
                false => assert_eq!(
                    parsed.unwrap_err(),
                    ReplayKeysError::CutoverTooFar(KeyPosition::Retiring(1))
                ),
            }
        }
    }

    /// Two good key files, `r1.key` (32 bytes) and `r2.key` (64 bytes).
    fn key_files() -> Files {
        Files::default()
            .with("r1.key", bytes(0x11, 32))
            .with("r2.key", bytes(0x22, 64))
    }

    fn file(path: &str) -> String {
        format!("{DIR}/{path}")
    }

    fn config(json: serde_json::Value) -> String {
        json.to_string()
    }

    /// A full configuration: current `r2`, retiring `r1` cut over at
    /// `cutover_at`.
    fn full(cutover_at: u64) -> String {
        config(serde_json::json!({
            "max_proof_ttl_seconds": 600,
            "current": {"version": "r2", "key_file": file("r2.key")},
            "retiring": [{"version": "r1", "key_file": file("r1.key"), "cutover_at": cutover_at}],
        }))
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn an_unset_or_empty_variable_is_no_keys() {
        for value in [None, Some(OsString::new())] {
            let keys = ReplayKeys::from_lookup_with(
                |_| value.clone(),
                at(NOW),
                |_| panic!("nothing is read"),
                |_| panic!("nothing is read"),
            );
            assert!(keys.unwrap().is_none());
        }
    }

    #[test]
    fn a_full_configuration_is_read() {
        let keys = key_files().parse(&full(1_000_000)).unwrap().unwrap();
        assert_eq!(keys.max_proof_ttl_seconds, 600);
        assert_eq!(keys.max_proof_ttl(), Duration::from_secs(600));
        assert_eq!(keys.current().version(), "r2");
        assert_eq!(keys.retiring().len(), 1);
        assert_eq!(keys.retiring()[0].key().version(), "r1");
        assert_eq!(keys.retiring()[0].drain_until(), at(1_000_000 + 600 + 240));
        // The digests are the keys' own: r2 is 64 bytes of 0x22, r1 32 of
        // 0x11.
        assert_eq!(
            keys.current().digest(b"m"),
            ReplayKey::new(String::new(), &bytes(0x22, 64)).digest(b"m")
        );
        assert_eq!(
            keys.retiring()[0].key().digest(b"m"),
            ReplayKey::new(String::new(), &bytes(0x11, 32)).digest(b"m")
        );
        assert_ne!(
            keys.current().digest(b"m"),
            keys.retiring()[0].key().digest(b"m")
        );
    }

    #[test]
    fn the_proof_lifetime_defaults_to_an_hour_and_retiring_to_none() {
        let keys = key_files()
            .parse(&config(serde_json::json!({
                "current": {"version": "r2", "key_file": file("r2.key")},
            })))
            .unwrap()
            .unwrap();
        assert_eq!(keys.max_proof_ttl_seconds, 3600);
        assert_eq!(keys.max_proof_ttl(), Duration::from_secs(3600));
        assert!(keys.retiring().is_empty());
        let keys = key_files()
            .parse(&config(serde_json::json!({
                "current": {"version": "r2", "key_file": file("r2.key")},
                "retiring": [{"version": "r1", "key_file": file("r1.key"), "cutover_at": 0}],
            })))
            .unwrap()
            .unwrap();
        assert_eq!(keys.retiring()[0].drain_until(), at(3600 + 240));
    }

    #[test]
    fn the_variable_and_its_file_are_checked() {
        let lookup = |value: &str| {
            let value = OsString::from(value);
            move |name: &str| (name == REPLAY_KEYS_FILE_VAR).then(|| value.clone())
        };
        let read_as = |contents: Option<Vec<u8>>| move |_: &Path| contents.clone();
        let cases: [(&str, Option<Vec<u8>>, ReplayKeysError); 5] = [
            (
                "keys.json",
                Some(b"{}".to_vec()),
                ReplayKeysError::NotAbsolute,
            ),
            (
                "./keys.json",
                Some(b"{}".to_vec()),
                ReplayKeysError::NotAbsolute,
            ),
            ("/keys.json", None, ReplayKeysError::Unreadable),
            ("/keys.json", Some(Vec::new()), ReplayKeysError::Empty),
            (
                "/keys.json",
                Some(vec![b' '; usize::try_from(MAX_FILE_SIZE).unwrap() + 1]),
                ReplayKeysError::TooLarge,
            ),
        ];
        for (value, contents, expected) in cases {
            assert_eq!(
                ReplayKeys::from_lookup_with(
                    lookup(value),
                    at(NOW),
                    read_as(contents),
                    |_| panic!("no key file is read")
                )
                .unwrap_err(),
                expected,
                "{value}"
            );
        }
    }

    #[test]
    fn the_file_is_one_object_of_the_known_members_each_once() {
        let current = format!(r#"{{"version": "r2", "key_file": "{}"}}"#, file("r2.key"));
        let retiring = |extra: &str| {
            format!(
                r#"[{{"version": "r1", "key_file": "{}", "cutover_at": 5{extra}}}]"#,
                file("r1.key")
            )
        };
        let cases = [
            "[]".to_owned(),
            "null".to_owned(),
            "{".to_owned(),
            "{}".to_owned(),
            format!(r#"{{"current": {current}}} {{}}"#),
            format!(r#"{{"current": {current}, "other": 1}}"#),
            format!(r#"{{"current": {current}, "current": {current}}}"#),
            format!(r#"{{"current": {current}, "retiring": null}}"#),
            format!(r#"{{"current": {current}, "max_proof_ttl_seconds": null}}"#),
            format!(r#"{{"current": {current}, "max_proof_ttl_seconds": 3600.0}}"#),
            format!(r#"{{"current": {current}, "max_proof_ttl_seconds": -1}}"#),
            format!(r#"{{"current": {current}, "max_proof_ttl_seconds": "3600"}}"#),
            format!(
                r#"{{"current": {current}, "max_proof_ttl_seconds": 1, "max_proof_ttl_seconds": 3600}}"#
            ),
            r#"{"current": {"version": "r2"}}"#.to_owned(),
            format!(r#"{{"current": {{"key_file": "{}"}}}}"#, file("r2.key")),
            format!(
                r#"{{"current": {{"version": "r2", "version": "r3", "key_file": "{}"}}}}"#,
                file("r2.key")
            ),
            format!(
                r#"{{"current": {{"version": "r2", "key_file": "{}", "cutover_at": 1}}}}"#,
                file("r2.key")
            ),
            format!(r#"{{"current": {current}, "retiring": {{}}}}"#),
            format!(
                r#"{{"current": {current}, "retiring": {}}}"#,
                retiring(", \"x\": 1")
            ),
            format!(
                r#"{{"current": {current}, "retiring": {}}}"#,
                retiring(", \"cutover_at\": 6")
            ),
            format!(
                r#"{{"current": {current}, "retiring": [{{"version": "r1", "key_file": "{}"}}]}}"#,
                file("r1.key")
            ),
            format!(
                r#"{{"current": {current}, "retiring": [{{"version": "r1", "key_file": "{}", "cutover_at": -5}}]}}"#,
                file("r1.key")
            ),
            format!(
                r#"{{"current": {current}, "retiring": [{{"version": "r1", "key_file": "{}", "cutover_at": 5.5}}]}}"#,
                file("r1.key")
            ),
            format!(
                r#"{{"current": {current}, "retiring": [{{"version": 1, "key_file": "{}", "cutover_at": 5}}]}}"#,
                file("r1.key")
            ),
        ];
        for json in cases {
            assert_eq!(
                key_files().parse(&json).unwrap_err(),
                ReplayKeysError::InvalidJson,
                "{json}"
            );
        }
        // The same members, each once, parse.
        let json = format!(r#"{{"current": {current}, "retiring": {}}}"#, retiring(""));
        assert!(key_files().parse(&json).unwrap().is_some());
    }

    // Mutant: an object read by a derived `Deserialize` alone, which also
    // takes the array of its members' values.
    #[test]
    fn an_array_of_an_objects_values_is_not_the_object() {
        let current = format!(r#"["r2", "{}"]"#, file("r2.key"));
        let object = format!(r#"{{"version": "r2", "key_file": "{}"}}"#, file("r2.key"));
        for json in [
            format!("[3600, {object}, []]"),
            format!(r#"{{"current": {current}}}"#),
            format!(
                r#"{{"current": {object}, "retiring": [["r1", "{}", 5]]}}"#,
                file("r1.key")
            ),
        ] {
            // No key file exists: the refusal comes before one is read.
            assert_eq!(
                Files::default().parse(&json).unwrap_err(),
                ReplayKeysError::InvalidJson,
                "{json}"
            );
        }
    }

    #[test]
    fn the_proof_lifetime_is_from_a_minute_to_a_day() {
        for (ttl, good) in [
            (0, false),
            (59, false),
            (60, true),
            (86_400, true),
            (86_401, false),
            (u64::MAX, false),
        ] {
            let json = config(serde_json::json!({
                "max_proof_ttl_seconds": ttl,
                "current": {"version": "r2", "key_file": file("r2.key")},
            }));
            match good {
                true => assert!(key_files().parse(&json).unwrap().is_some(), "{ttl}"),
                false => assert_eq!(
                    key_files().parse(&json).unwrap_err(),
                    ReplayKeysError::MaxProofTtlOutOfRange,
                    "{ttl}"
                ),
            }
        }
    }

    #[test]
    fn versions_are_short_ids_of_a_safe_alphabet_and_unique() {
        let with_versions = |current: &str, retiring: &str| {
            config(serde_json::json!({
                "current": {"version": current, "key_file": file("r2.key")},
                "retiring": [{"version": retiring, "key_file": file("r1.key"), "cutover_at": 5}],
            }))
        };
        let longest = "v".repeat(64);
        for good in ["r1-2024.01_a", "A", "0", ".", "_-", longest.as_str()] {
            assert!(
                key_files()
                    .parse(&with_versions(good, "other"))
                    .unwrap()
                    .is_some(),
                "{good}"
            );
        }
        let too_long = "v".repeat(65);
        for bad in [
            "",
            too_long.as_str(),
            "r 1",
            "r/1",
            "r:1",
            "r1\n",
            "é",
            "r+1",
        ] {
            assert_eq!(
                key_files().parse(&with_versions(bad, "r1")).unwrap_err(),
                ReplayKeysError::InvalidVersion(KeyPosition::Current),
                "{bad:?}"
            );
            assert_eq!(
                key_files().parse(&with_versions("r2", bad)).unwrap_err(),
                ReplayKeysError::InvalidVersion(KeyPosition::Retiring(1)),
                "{bad:?}"
            );
        }
        // The second of the two is the one named.
        assert_eq!(
            key_files().parse(&with_versions("r1", "r1")).unwrap_err(),
            ReplayKeysError::DuplicateVersion(KeyPosition::Retiring(1))
        );
        // Versions compare exactly: another case is another version.
        assert!(
            key_files()
                .parse(&with_versions("r1", "R1"))
                .unwrap()
                .is_some()
        );
        let two_retiring = config(serde_json::json!({
            "current": {"version": "r3", "key_file": file("r2.key")},
            "retiring": [
                {"version": "r1", "key_file": file("r1.key"), "cutover_at": 5},
                {"version": "r1", "key_file": file("r2.key"), "cutover_at": 6},
            ],
        }));
        assert_eq!(
            key_files().parse(&two_retiring).unwrap_err(),
            ReplayKeysError::DuplicateVersion(KeyPosition::Retiring(2))
        );
    }

    #[test]
    fn at_most_seven_retiring_keys_with_the_current_one_a_full_set() {
        assert_eq!(MAX_RETIRING_KEYS, 7);
        let with_retiring = |count: usize| {
            let retiring: Vec<_> = (0..count)
                .map(|index| {
                    serde_json::json!({
                        "version": format!("old{index}"),
                        "key_file": file(&format!("old{index}.key")),
                        "cutover_at": 1000,
                    })
                })
                .collect();
            config(serde_json::json!({
                "current": {"version": "new", "key_file": file("r2.key")},
                "retiring": retiring,
            }))
        };
        // Each retiring entry has a key of its own.
        let files = || {
            (0..=MAX_RETIRING_KEYS).fold(key_files(), |files, index| {
                let fill = 0x30 + u8::try_from(index).unwrap();
                files.with(&format!("old{index}.key"), bytes(fill, 32))
            })
        };
        let keys = files()
            .parse(&with_retiring(MAX_RETIRING_KEYS))
            .unwrap()
            .unwrap();
        assert_eq!(keys.keys_at(at(0)).count(), MAX_ASSERTION_SET);
        assert_eq!(
            files()
                .parse(&with_retiring(MAX_RETIRING_KEYS + 1))
                .unwrap_err(),
            ReplayKeysError::TooManyRetiring
        );
    }

    #[test]
    fn key_files_are_absolute_paths_of_32_to_64_bytes() {
        let with_files = |current: &str, retiring: &str| {
            config(serde_json::json!({
                "current": {"version": "r2", "key_file": current},
                "retiring": [{"version": "r1", "key_file": retiring, "cutover_at": 5}],
            }))
        };
        let (r1, r2) = (file("r1.key"), file("r2.key"));
        for relative in ["", "r2.key", "./r2.key", "run/skyoauth/r2.key"] {
            assert_eq!(
                key_files().parse(&with_files(relative, &r1)).unwrap_err(),
                ReplayKeysError::KeyFileNotAbsolute(KeyPosition::Current),
                "{relative}"
            );
            assert_eq!(
                key_files().parse(&with_files(&r2, relative)).unwrap_err(),
                ReplayKeysError::KeyFileNotAbsolute(KeyPosition::Retiring(1)),
                "{relative}"
            );
        }
        let missing = file("missing.key");
        assert_eq!(
            key_files().parse(&with_files(&missing, &r1)).unwrap_err(),
            ReplayKeysError::KeyFileUnreadable(KeyPosition::Current)
        );
        assert_eq!(
            key_files().parse(&with_files(&r2, &missing)).unwrap_err(),
            ReplayKeysError::KeyFileUnreadable(KeyPosition::Retiring(1))
        );
        for (len, good) in [
            (0, false),
            (31, false),
            (32, true),
            (33, true),
            (64, true),
            (65, false),
            (4096, false),
        ] {
            let files = key_files().with("sized.key", bytes(0x33, len));
            let parsed = files.parse(&with_files(&file("sized.key"), &r1));
            match good {
                true => assert!(parsed.unwrap().is_some(), "{len}"),
                false => assert_eq!(
                    parsed.unwrap_err(),
                    ReplayKeysError::KeyLength(KeyPosition::Current),
                    "{len}"
                ),
            }
            let files = key_files().with("sized.key", bytes(0x33, len));
            let parsed = files.parse(&with_files(&r2, &file("sized.key")));
            match good {
                true => assert!(parsed.unwrap().is_some(), "{len}"),
                false => assert_eq!(
                    parsed.unwrap_err(),
                    ReplayKeysError::KeyLength(KeyPosition::Retiring(1)),
                    "{len}"
                ),
            }
        }
    }

    /// The members are all checked before any key file is read: a bad
    /// member is reported even when every key file is missing.
    #[test]
    fn the_members_are_checked_before_any_key_file_is_read() {
        let json = config(serde_json::json!({
            "current": {"version": "r2", "key_file": file("missing2.key")},
            "retiring": [{"version": "r1", "key_file": "relative.key", "cutover_at": 5}],
        }));
        assert_eq!(
            Files::default().parse(&json).unwrap_err(),
            ReplayKeysError::KeyFileNotAbsolute(KeyPosition::Retiring(1))
        );
        let json = config(serde_json::json!({
            "current": {"version": "r2", "key_file": file("missing2.key")},
            "retiring": [{"version": "r1", "key_file": file("r1.key"), "cutover_at": u64::MAX}],
        }));
        assert_eq!(
            Files::default().parse(&json).unwrap_err(),
            ReplayKeysError::CutoverTooFar(KeyPosition::Retiring(1))
        );
    }

    #[test]
    fn the_drain_is_the_cutover_plus_the_proof_lifetime_plus_the_skew_ceiling() {
        assert_eq!(drain_until(0, 60), Some(at(300)));
        assert_eq!(drain_until(1_798_761_600, 3600), Some(at(1_798_765_440)));
        assert_eq!(drain_until(1_798_761_600, 86_400), Some(at(1_798_848_240)));
        // Overflow of the sum, at either addition, refuses.
        assert_eq!(drain_until(u64::MAX, 60), None);
        assert_eq!(drain_until(u64::MAX - 60 - 239, 60), None);
        // The largest sum is what the system clock makes of it.
        assert_eq!(
            drain_until(u64::MAX - 60 - 240, 60),
            UNIX_EPOCH.checked_add(Duration::from_secs(u64::MAX))
        );
        // A sum past what `SystemTime` holds (i64 seconds on Unix) refuses.
        #[cfg(unix)]
        {
            let beyond = u64::try_from(i64::MAX).unwrap();
            assert_eq!(drain_until(beyond, 60), None);
            let last = beyond - 60 - 240;
            assert_eq!(
                drain_until(last, 60),
                Some(UNIX_EPOCH + Duration::from_secs(beyond))
            );
        }
        // Through the file: the second retiring key's cutover is out of
        // range, so no drain is computed from it.
        let json = config(serde_json::json!({
            "current": {"version": "r3", "key_file": file("r2.key")},
            "retiring": [
                {"version": "r2", "key_file": file("r2.key"), "cutover_at": 5},
                {"version": "r1", "key_file": file("r1.key"), "cutover_at": u64::MAX - 100},
            ],
        }));
        assert_eq!(
            key_files().parse(&json).unwrap_err(),
            ReplayKeysError::CutoverTooFar(KeyPosition::Retiring(2))
        );
    }

    #[test]
    fn a_retiring_key_is_written_only_before_its_drain_ends() {
        // max_proof_ttl_seconds 600: r1's drain ends at 1000 + 840.
        let keys = key_files().parse(&full(1000)).unwrap().unwrap();
        let drain = at(1840);
        let versions = |when: SystemTime| -> Vec<(String, Option<SystemTime>)> {
            keys.keys_at(when)
                .map(|(key, cap)| (key.version().to_owned(), cap))
                .collect()
        };
        let both = vec![("r2".to_owned(), None), ("r1".to_owned(), Some(drain))];
        // Before the cutover, at it and during the drain: both keys, r1's
        // rows capped at its drain.
        assert_eq!(versions(at(0)), both);
        assert_eq!(versions(at(1000)), both);
        assert_eq!(versions(drain - Duration::from_micros(1)), both);
        // From the drain's end on, the current key alone.
        assert_eq!(versions(drain), vec![("r2".to_owned(), None)]);
        assert_eq!(
            versions(at(u64::from(u32::MAX))),
            vec![("r2".to_owned(), None)]
        );
    }

    /// RFC 4231, test case 2: the digest is plain HMAC-SHA-256.
    #[test]
    fn the_digest_is_hmac_sha_256() {
        let key = ReplayKey::new("rfc4231".to_owned(), b"Jefe");
        assert_eq!(
            crate::hex::lowercase(&key.digest(b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    /// The key file's bytes are the key, all of them: 0 to 31 (32 bytes),
    /// 0 to 63 (64 bytes), and 0 to 31 followed by a newline (33 bytes)
    /// each give the HMAC-SHA-256 of their own bytes (computed
    /// independently).
    #[test]
    fn the_key_files_bytes_are_the_key_exactly() {
        let counting = |len: u8| (0..len).collect::<Vec<u8>>();
        let mut with_newline = counting(32);
        with_newline.push(b'\n');
        for (contents, expected) in [
            (
                counting(32),
                "684a79fb4a3a8b9c7928390b784f8c1c3120195c8f6c6d173ddf368a3427d17b",
            ),
            (
                counting(64),
                "9dd13d2ee3b24d132e5503fc069c10811e9f901c990684670fc2723429660f2f",
            ),
            (
                with_newline,
                "5bfebbaaffc607816deb3fcf1bde6de39b741d99eec6065782bef95756112d51",
            ),
        ] {
            let keys = Files::default()
                .with("k.key", contents)
                .parse(&config(serde_json::json!({
                    "current": {"version": "k", "key_file": file("k.key")},
                })))
                .unwrap()
                .unwrap();
            assert_eq!(
                crate::hex::lowercase(&keys.current().digest(b"skyoauth replay digest")),
                expected
            );
        }
    }

    /// No error and no `Debug` shows a version, a path, a time or key
    /// material.
    #[test]
    fn neither_errors_nor_debug_show_values_paths_or_key_bytes() {
        const VERSION: &str = "markerversion";
        const KEY_TEXT: &str = "markerkeymarkerkeymarkerkeymarkerkey";
        let secret_files = || {
            Files::default()
                .with("markerkey.key", KEY_TEXT)
                .with("other.key", "othermarkerothermarkerothermarker")
        };
        let good = config(serde_json::json!({
            "max_proof_ttl_seconds": 4321,
            "current": {"version": VERSION, "key_file": file("markerkey.key")},
            "retiring": [{"version": "markerold", "key_file": file("other.key"), "cutover_at": 987_654_321}],
        }));
        let keys = secret_files().parse(&good).unwrap().unwrap();
        // `Debug` shows the proof lifetime, which is no secret.
        let shown = [
            format!("{keys:?}"),
            format!("{:?}", keys.current()),
            format!("{:?}", keys.retiring()),
        ];
        assert!(shown[0].contains("4321"), "{}", shown[0]);
        let errors = [
            config(serde_json::json!({
                "current": {"version": VERSION, "key_file": file("markerkey.key")},
                "markerunknown": VERSION,
            })),
            config(serde_json::json!({
                "current": {"version": "marker version", "key_file": file("markerkey.key")},
            })),
            config(serde_json::json!({
                "current": {"version": VERSION, "key_file": file("markerkey.key")},
                "retiring": [{"version": VERSION, "key_file": file("other.key"), "cutover_at": 987_654_321}],
            })),
            config(serde_json::json!({
                "current": {"version": VERSION, "key_file": "markerrelative.key"},
            })),
            config(serde_json::json!({
                "current": {"version": VERSION, "key_file": file("markermissing.key")},
            })),
            config(serde_json::json!({
                "max_proof_ttl_seconds": 4_321_000,
                "current": {"version": VERSION, "key_file": file("markerkey.key")},
            })),
            config(serde_json::json!({
                "current": {"version": VERSION, "key_file": file("markerkey.key")},
                "retiring": [{"version": "markerold", "key_file": file("other.key"), "cutover_at": u64::MAX}],
            })),
        ]
        .into_iter()
        .map(|json| secret_files().parse(&json).unwrap_err())
        .chain([Files::default()
            .with("markerkey.key", "markershort")
            .parse(&config(serde_json::json!({
                "current": {"version": VERSION, "key_file": file("markerkey.key")},
            })))
            .unwrap_err()])
        .collect::<Vec<_>>();
        let messages: Vec<String> = errors.iter().map(ToString::to_string).collect();
        let texts: Vec<String> = messages
            .iter()
            .cloned()
            .chain(errors.iter().map(|error| format!("{error:?}")))
            .collect();
        let key_hex = crate::hex::lowercase(KEY_TEXT.as_bytes());
        let hidden = [
            "marker",
            DIR,
            "987654",
            KEY_TEXT,
            key_hex.as_str(),
            "109, 97, 114",
        ];
        for text in shown.iter().chain(&texts) {
            for value in hidden {
                assert!(!text.contains(value), "{value} in {text}");
            }
        }
        assert_eq!(errors.len(), 8);
        for text in &messages {
            assert!(text.contains(REPLAY_KEYS_FILE_VAR), "{text}");
        }
        for text in &texts {
            assert!(!text.contains("4321"), "{text}");
        }
    }

    /// The buffer a key file was read into is overwritten once the key is
    /// built, and one of a refused length too; the key keeps its bytes.
    #[test]
    fn the_key_files_buffer_is_wiped() {
        let mut buffer = bytes(0x5a, 32);
        let key = key_of(KeyPosition::Current, "v".to_owned(), &mut buffer).unwrap();
        assert_eq!(buffer, bytes(0, 32));
        assert_eq!(
            key.digest(b"m"),
            ReplayKey::new(String::new(), &bytes(0x5a, 32)).digest(b"m")
        );
        let mut refused = bytes(0x5a, 65);
        assert_eq!(
            key_of(KeyPosition::Retiring(3), "v".to_owned(), &mut refused).unwrap_err(),
            ReplayKeysError::KeyLength(KeyPosition::Retiring(3))
        );
        assert_eq!(refused, bytes(0, 65));
    }

    /// The production reader: real files in a fresh directory, a directory
    /// that is not a regular file, and a missing file.
    #[test]
    fn the_files_are_read_from_the_file_system() {
        let directory =
            std::env::temp_dir().join(format!("skyoauth-replay-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let write = |name: &str, contents: &[u8]| {
            let path = directory.join(name);
            std::fs::write(&path, contents).unwrap();
            path
        };
        let r2 = write("r2.key", &bytes(0x22, 64));
        let r1 = write("r1.key", &bytes(0x11, 32));
        let json = write(
            "keys.json",
            config(serde_json::json!({
                "current": {"version": "r2", "key_file": r2.to_str().unwrap()},
                "retiring": [{"version": "r1", "key_file": r1.to_str().unwrap(), "cutover_at": 7}],
            }))
            .as_bytes(),
        );
        let lookup = |path: &Path| {
            let value = path.as_os_str().to_owned();
            move |name: &str| (name == REPLAY_KEYS_FILE_VAR).then(|| value.clone())
        };
        let keys = ReplayKeys::from_lookup(lookup(&json)).unwrap().unwrap();
        assert_eq!(
            keys.current().digest(b"m"),
            ReplayKey::new(String::new(), &bytes(0x22, 64)).digest(b"m")
        );
        assert_eq!(keys.retiring()[0].drain_until(), at(7 + 3600 + 240));
        assert_eq!(
            ReplayKeys::from_lookup(lookup(&directory)).unwrap_err(),
            ReplayKeysError::Unreadable
        );
        let directory_key = write(
            "directory-key.json",
            config(serde_json::json!({
                "current": {"version": "r2", "key_file": directory.to_str().unwrap()},
            }))
            .as_bytes(),
        );
        assert_eq!(
            ReplayKeys::from_lookup(lookup(&directory_key)).unwrap_err(),
            ReplayKeysError::KeyFileUnreadable(KeyPosition::Current)
        );
        assert_eq!(
            ReplayKeys::from_lookup(lookup(&directory.join("missing.json"))).unwrap_err(),
            ReplayKeysError::Unreadable
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
