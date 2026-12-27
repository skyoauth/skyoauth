//! The text of the pair's key file and public key file
//! (docs/proposals/recovery-hybrid-key.md, section 1), bytes to keys:
//! [`parse_key_file`] and [`parse_public_key_file`]; and [`generate_key`],
//! a new key's two texts (section 5, `keygen`).
//!
//! The binary reads the files (the file checks, the bounded read, and the
//! I/O refusal of a file above [`MAX_KEY_FILE_BYTES`](super::MAX_KEY_FILE_BYTES)
//! or [`MAX_PUBLIC_KEY_FILE_BYTES`](super::MAX_PUBLIC_KEY_FILE_BYTES)); these
//! parsers read what it read, and touch no file themselves.

use std::fmt;

use aws_lc_rs::{
    encoding::AsBigEndian as _,
    rand,
    signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair},
};
use zeroize::Zeroizing;

use super::{
    KEY_FILE_HEADER, KEY_FILE_LENGTH, KEY_FILE_VERSION_PREFIX, MLDSA87_SEED_LENGTH,
    P384_SCALAR_LENGTH, PUBLIC_KEY_FILE_HEADER, PUBLIC_KEY_FILE_LENGTH, PairKeyError,
    PairPublicKey, PairSigner,
};
use crate::text::{decode_hex, decode_hex_into, encode_hex, encode_hex_into};

/// Where the seed's digits start in the key file: after the header and its
/// newline.
const SEED_AT: usize = KEY_FILE_HEADER.len() + 1;

/// Where the newline after the seed's digits is.
const SEED_END: usize = SEED_AT + 2 * MLDSA87_SEED_LENGTH;

/// Where the scalar's digits start.
const SCALAR_AT: usize = SEED_END + 1;

/// Where the final newline is.
const SCALAR_END: usize = SCALAR_AT + 2 * P384_SCALAR_LENGTH;

// The layout of section 1: newlines at 37, 102 and 199, 200 bytes.
const _: () = {
    assert!(KEY_FILE_HEADER.len() == 37);
    assert!(SEED_END == 102);
    assert!(SCALAR_END == 199);
    assert!(KEY_FILE_LENGTH == SCALAR_END + 1);
    assert!(KEY_FILE_LENGTH == 200);
    assert!(PUBLIC_KEY_FILE_LENGTH == 5436);
};

/// Why bytes are not a key file this build reads. Carries no byte of the
/// file, no offset and no length: `Debug` names the class only, `Display`
/// is fixed text (section 1, "What an error prints"; section 7). One
/// message for every error within a class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyTextError {
    /// The text starts with `skyoauth-recovery-key-v` but does not start
    /// with this version's header,
    /// [`KEY_FILE_HEADER`](super::KEY_FILE_HEADER): a version this build
    /// does not read (`v2`, `v10`, another algorithm, a cut header).
    UnknownVersion,
    /// Any other layout error: text without that prefix, or text that
    /// starts with the header but is not laid out as section 1 says (a
    /// `\r` or a space after the header included).
    NotRecoveryKey,
    /// The layout is right, but the provider refuses the seed or the
    /// scalar.
    KeyNotValid,
}

impl fmt::Display for KeyTextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownVersion => "unknown key file version",
            Self::NotRecoveryKey => "the file is not a recovery key file",
            Self::KeyNotValid => "the key is not valid",
        })
    }
}

impl std::error::Error for KeyTextError {}

/// The pair of the key file whose bytes are `bytes` (section 1):
///
/// ```text
/// offset  bytes  content
/// 0       37     "skyoauth-recovery-key-v1 mldsa87+p384"
/// 37      1      "\n"
/// 38      64     ML-DSA-87 seed, 32 bytes, lowercase hex
/// 102     1      "\n"
/// 103     96     P-384 private scalar, 48 bytes big-endian, lowercase hex
/// 199     1      "\n"
/// ```
///
/// Exactly these 200 bytes: the header compared byte for byte, a newline
/// at offsets 37, 102 and 199 and nowhere else, only `0-9a-f` in the hex
/// fields, the final newline required, no `\r`, no byte order mark, no
/// trailing byte. The seed and the scalar are decoded in place into
/// fixed-size arrays wiped on drop, and lent to [`PairSigner::from_seeds`],
/// which wipes them; `bytes` is the caller's to wipe.
///
/// # Errors
///
/// [`KeyTextError::UnknownVersion`] when the text starts with the version
/// prefix but not with the header, [`KeyTextError::NotRecoveryKey`] for any
/// other layout error (so a `\r\n` file or a space after the header is not
/// a recovery key file, not an unknown version), then [`KeyTextError::KeyNotValid`] for a
/// seed or scalar the provider refuses.
pub fn parse_key_file(bytes: &[u8]) -> Result<PairSigner, KeyTextError> {
    if !bytes.starts_with(KEY_FILE_HEADER.as_bytes()) {
        return Err(if bytes.starts_with(KEY_FILE_VERSION_PREFIX.as_bytes()) {
            KeyTextError::UnknownVersion
        } else {
            KeyTextError::NotRecoveryKey
        });
    }
    if bytes.len() != KEY_FILE_LENGTH
        || bytes[SEED_AT - 1] != b'\n'
        || bytes[SEED_END] != b'\n'
        || bytes[SCALAR_END] != b'\n'
    {
        return Err(KeyTextError::NotRecoveryKey);
    }
    let mut seed = Zeroizing::new([0_u8; MLDSA87_SEED_LENGTH]);
    let mut scalar = Zeroizing::new([0_u8; P384_SCALAR_LENGTH]);
    decode_hex_into(&bytes[SEED_AT..SEED_END], &mut seed[..])
        .and_then(|()| decode_hex_into(&bytes[SCALAR_AT..SCALAR_END], &mut scalar[..]))
        .ok_or(KeyTextError::NotRecoveryKey)?;
    PairSigner::from_seeds(&mut seed, &mut scalar).map_err(|_| KeyTextError::KeyNotValid)
}

/// A new recovery key, as [`generate_key`] makes it: the texts of its two
/// files and its identity. The key file's text is the secret, wiped on
/// drop.
pub struct GeneratedKey {
    /// Boxed before a secret byte is in it, so that moving this value moves
    /// no copy of the secret.
    key_file: Box<Zeroizing<[u8; KEY_FILE_LENGTH]>>,
    public_file: String,
    identity: String,
}

impl GeneratedKey {
    /// The key file's text, secret.
    pub fn key_file(&self) -> &[u8] {
        &self.key_file[..]
    }

    /// The public key file's text.
    pub fn public_file(&self) -> &[u8] {
        self.public_file.as_bytes()
    }

    /// The recovery identity of the public key (section 3).
    pub fn identity(&self) -> &str {
        &self.identity
    }
}

impl fmt::Debug for GeneratedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GeneratedKey(..)")
    }
}

/// Why [`generate_key`] made no key. Carries no byte of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeygenError {
    /// The provider drew or generated no key.
    Provider,
    /// The key that its own text gives does not sign and verify.
    SelfTest,
}

impl fmt::Display for KeygenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Provider => "the key cannot be generated",
            Self::SelfTest => "the generated key fails its self-test",
        })
    }
}

impl std::error::Error for KeygenError {}

/// A new pair, from the operating system's randomness: the ML-DSA-87 seed
/// drawn here (so that generating a key and loading one are one code path)
/// and a P-384 key generated by the provider, whose scalar is taken. The key
/// is then read back from its own text by [`parse_key_file`], which derives
/// the public key that is handed out, and that pair signs and verifies a
/// fixed self-test message.
///
/// The provider aborts the process when a random draw fails.
///
/// # Errors
///
/// [`KeygenError`].
pub fn generate_key() -> Result<GeneratedKey, KeygenError> {
    let mut seed = Zeroizing::new([0_u8; MLDSA87_SEED_LENGTH]);
    rand::fill(&mut seed[..]).map_err(|_| KeygenError::Provider)?;
    let p384 = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING)
        .map_err(|_| KeygenError::Provider)?;
    let scalar = p384
        .private_key()
        .as_be_bytes()
        .map_err(|_| KeygenError::Provider)?;
    if scalar.as_ref().len() != P384_SCALAR_LENGTH {
        return Err(KeygenError::Provider);
    }
    let mut key_file = Box::new(Zeroizing::new([b'\n'; KEY_FILE_LENGTH]));
    key_file[..KEY_FILE_HEADER.len()].copy_from_slice(KEY_FILE_HEADER.as_bytes());
    encode_hex_into(&seed[..], &mut key_file[SEED_AT..SEED_END]);
    encode_hex_into(scalar.as_ref(), &mut key_file[SCALAR_AT..SCALAR_END]);
    let signer = parse_key_file(&key_file[..]).map_err(|_| KeygenError::SelfTest)?;
    signer.self_test().map_err(|_| KeygenError::SelfTest)?;
    let public_key = signer.public_key();
    Ok(GeneratedKey {
        key_file,
        public_file: format!(
            "{PUBLIC_KEY_FILE_HEADER}\n{}\n",
            encode_hex(public_key.as_bytes())
        ),
        identity: public_key.identity(),
    })
}

/// Why bytes are not a public key file this build reads. Carries no byte
/// of the file: `Debug` names the reason only, `Display` is fixed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKeyTextError {
    /// Not the layout of section 1: the header line, the 5390 lowercase
    /// hexadecimal digits of the public encoding and a newline, 5436 bytes
    /// exactly.
    NotPublicKey,
    /// The layout is right, but the encoding is not a pair public key
    /// ([`PairPublicKey::from_bytes`]).
    Key(PairKeyError),
}

impl fmt::Display for PublicKeyTextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotPublicKey => "the file is not a recovery public key file",
            Self::Key(_) => "the file's recovery public key is refused",
        })
    }
}

impl std::error::Error for PublicKeyTextError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Key(err) => Some(err),
            Self::NotPublicKey => None,
        }
    }
}

/// The pair public key of the public key file whose bytes are `bytes`
/// (section 1): `skyoauth-recovery-public-key-v1 mldsa87+p384`, a newline,
/// the 5390 lowercase hexadecimal digits of the public encoding (section
/// 2) and a newline, 5436 bytes exactly, checked as
/// [`PairPublicKey::from_bytes`] checks a key. Not secret.
///
/// # Errors
///
/// [`PublicKeyTextError::NotPublicKey`] for any layout error, then
/// [`PublicKeyTextError::Key`] for an encoding that is not a pair public
/// key.
pub fn parse_public_key_file(bytes: &[u8]) -> Result<PairPublicKey, PublicKeyTextError> {
    let digits = bytes
        .strip_prefix(PUBLIC_KEY_FILE_HEADER.as_bytes())
        .and_then(|rest| rest.strip_prefix(b"\n"))
        .and_then(|rest| rest.strip_suffix(b"\n"))
        .filter(|_| bytes.len() == PUBLIC_KEY_FILE_LENGTH)
        .ok_or(PublicKeyTextError::NotPublicKey)?;
    let encoding = std::str::from_utf8(digits)
        .ok()
        .and_then(decode_hex)
        .ok_or(PublicKeyTextError::NotPublicKey)?;
    PairPublicKey::from_bytes(&encoding).map_err(PublicKeyTextError::Key)
}

#[cfg(test)]
mod tests;
