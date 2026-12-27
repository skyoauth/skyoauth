//! [`RecoveryPublicKey`] and its checks.

use std::fmt;

use ed25519_dalek::VerifyingKey;

use super::{
    PAIR_PUBLIC_KEY_LENGTH, PairPublicKey, RECOVERY_PUBLIC_KEY_LENGTH, RecoveryKey,
    RecoveryKeyAlgorithm, recovery_key_identity,
};
use crate::text::{decode_hex, encode_hex};

/// Why bytes or text are not a usable recovery public key. Carries no input
/// byte: `Debug` names the variant only, `Display` is fixed text.
///
/// The byte checks run in the service's order, and each `Display` is the
/// service's message for it: [`KeyError::Length`], then
/// [`KeyError::Undecodable`], [`KeyError::NotCanonical`] and
/// [`KeyError::SmallOrder`]. So a non-canonical encoding of a small-order
/// point is [`KeyError::NotCanonical`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// The text is not exactly 64 lowercase hexadecimal digits (only from
    /// [`RecoveryPublicKey::from_hex`]). The service's restoration plan
    /// refuses the same text before its byte checks.
    NotHex,
    /// Not 32 bytes.
    Length,
    /// 32 bytes that decode to no curve point.
    Undecodable,
    /// A point whose encoding is not its canonical one.
    NotCanonical,
    /// A point of small order (a weak key).
    SmallOrder,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotHex => "recovery public key is not 64 lowercase hexadecimal digits",
            Self::Length => "recovery public key is not a 32-byte Ed25519 key",
            Self::Undecodable => "recovery public key is not an Ed25519 point",
            Self::NotCanonical => "recovery public key is not canonically encoded",
            Self::SmallOrder => "recovery public key is a small-order Ed25519 point",
        })
    }
}

impl std::error::Error for KeyError {}

/// A recovery public key that passed the service's checks, of either
/// algorithm, as the deployment-local transport's `bootstrap` and
/// `issue_challenge` carry it:
///
/// - a raw 32-byte Ed25519 key, a canonically encoded curve point not of
///   small order ([`RecoveryPublicKey::from_bytes`],
///   [`RecoveryPublicKey::from_hex`]);
/// - the public encoding of a hybrid pair, checked by
///   [`PairPublicKey::from_bytes`] ([`RecoveryPublicKey::from_pair`]).
///
/// The constructors of the Ed25519 key are unchanged; the transport's
/// algorithm member is derived from the key
/// ([`RecoveryPublicKey::algorithm`];
/// docs/proposals/recovery-hybrid-key.md, section 9, "Protected tests in
/// PR 2"). The key is `Copy`: the pair's 2695 bytes are held inline.
///
/// A public key is not secret, but `Debug` prints no byte of it, like the
/// service's types that carry key material; [`RecoveryPublicKey::to_hex`]
/// is the explicit way to show it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecoveryPublicKey {
    algorithm: RecoveryKeyAlgorithm,
    /// The encoding, then zeros: the first 32 bytes for Ed25519, all of
    /// them for a pair.
    bytes: [u8; PAIR_PUBLIC_KEY_LENGTH],
}

impl fmt::Debug for RecoveryPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryPublicKey(..)")
    }
}

impl From<&PairPublicKey> for RecoveryPublicKey {
    fn from(key: &PairPublicKey) -> Self {
        Self::from_pair(key)
    }
}

impl From<&RecoveryKey> for RecoveryPublicKey {
    /// The key of either algorithm. An [`RecoveryKey::Ed25519`] holds an
    /// Ed25519 key wherever the crate makes one.
    fn from(key: &RecoveryKey) -> Self {
        match key {
            RecoveryKey::Ed25519(key) => *key,
            RecoveryKey::Pair(key) => Self::from_pair(key),
        }
    }
}

impl RecoveryPublicKey {
    /// The pair `key`, checked when it was made.
    pub fn from_pair(key: &PairPublicKey) -> Self {
        Self {
            algorithm: RecoveryKeyAlgorithm::MlDsa87P384,
            bytes: *key.as_bytes(),
        }
    }

    /// The key's algorithm: [`RecoveryKeyAlgorithm::Ed25519`] for a key of
    /// [`RecoveryPublicKey::from_bytes`] or [`RecoveryPublicKey::from_hex`],
    /// [`RecoveryKeyAlgorithm::MlDsa87P384`] for one of
    /// [`RecoveryPublicKey::from_pair`].
    pub const fn algorithm(&self) -> RecoveryKeyAlgorithm {
        self.algorithm
    }

    /// The key in `bytes`, an Ed25519 key, checked as the service checks
    /// it.
    ///
    /// # Errors
    ///
    /// The first check `bytes` fails, in this order:
    /// [`KeyError::Length`], [`KeyError::Undecodable`],
    /// [`KeyError::NotCanonical`], [`KeyError::SmallOrder`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        let bytes: &[u8; RECOVERY_PUBLIC_KEY_LENGTH] =
            bytes.try_into().map_err(|_| KeyError::Length)?;
        // ZIP-215 decoding: accepts a `y` at or above the field prime and a
        // negative zero `x`, so the re-encoding below is the canonical check.
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| KeyError::Undecodable)?;
        if key.to_edwards().compress().as_bytes() != bytes {
            return Err(KeyError::NotCanonical);
        }
        if key.is_weak() {
            return Err(KeyError::SmallOrder);
        }
        let mut inline = [0; PAIR_PUBLIC_KEY_LENGTH];
        inline[..RECOVERY_PUBLIC_KEY_LENGTH].copy_from_slice(bytes);
        Ok(Self {
            algorithm: RecoveryKeyAlgorithm::Ed25519,
            bytes: inline,
        })
    }

    /// The key in `text`, 64 lowercase hexadecimal digits (the form of the
    /// restoration plan and of the deployment-local transport), checked as
    /// [`RecoveryPublicKey::from_bytes`] checks its bytes.
    ///
    /// # Errors
    ///
    /// [`KeyError::NotHex`] for text of another length (in bytes) or with a
    /// character that is not a lowercase hexadecimal digit; otherwise the
    /// errors of [`RecoveryPublicKey::from_bytes`].
    pub fn from_hex(text: &str) -> Result<Self, KeyError> {
        if text.len() != 2 * RECOVERY_PUBLIC_KEY_LENGTH {
            return Err(KeyError::NotHex);
        }
        let bytes = decode_hex(text).ok_or(KeyError::NotHex)?;
        Self::from_bytes(&bytes)
    }

    /// The key's encoding: the 32 bytes of an Ed25519 key, the 2695 bytes
    /// of a pair's public encoding.
    pub fn as_bytes(&self) -> &[u8] {
        match self.algorithm {
            RecoveryKeyAlgorithm::Ed25519 => &self.bytes[..RECOVERY_PUBLIC_KEY_LENGTH],
            RecoveryKeyAlgorithm::MlDsa87P384 => &self.bytes,
        }
    }

    /// The encoding as lowercase hexadecimal digits: 64 for Ed25519, 5390
    /// for a pair.
    pub fn to_hex(&self) -> String {
        encode_hex(self.as_bytes())
    }

    /// The key's recovery identity, of its algorithm over its encoding
    /// (docs/proposals/recovery-hybrid-key.md, section 3; see
    /// [`recovery_key_identity`]).
    pub fn identity(&self) -> String {
        recovery_key_identity(self.algorithm, self.as_bytes())
    }
}
