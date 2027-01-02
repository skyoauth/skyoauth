//! The public access-token signer (M2 WP5, part 5a; tasks T20.2; the M2
//! decision record, U2, U3, "Public key life cycle" and "WP5 (lead
//! decisions)"; token-profiles TP-001, TP-004, TP-012, TP-014 and TP-031 to
//! TP-046): the library that loads an issuer key's private half and signs
//! what the core's [`check_signable`] let through. The server's start loads
//! the active key when `SKYOAUTH_SIGNING_KEY_DIR` is set, and the token
//! route ([`crate::token_route`]) signs with it.
//!
//! # The key
//!
//! [`SigningKey::load`] reads the key an `issuer_key_version` row registers
//! ([`KeyRegistration`]) from the deployment's signing key directory (U3:
//! a mounted file; "WP5 (lead decisions)": PKCS#8 files in one configured
//! directory, `signing_key_reference` a plain file name in it), once; the
//! read blocks. It checks, in this order, the first failure being the
//! refusal ([`SigningKeyError`]):
//!
//! 1. the row: its `kid` is 1 to 255 bytes, as the column allows; its
//!    `algorithm` is exactly `ES256` or `ES384` (U2; the JWS names, as the
//!    claims' `alg` holds them: inferred, `0013` leaves the names to the
//!    writing service);
//! 2. the directory is an absolute path (inferred, as the replay key files'
//!    paths are), and `signing_key_reference` a plain file name in it: 1 to
//!    255 bytes, neither `.` nor `..`, with no `/`, `\` or NUL;
//! 3. the file is read as the service reads its other secret files (the
//!    replay digest keys'): a regular file, or a symbolic link to one (a
//!    mounted Kubernetes Secret is one), at most one byte more than
//!    [`MAX_KEY_FILE_BYTES`] read into one buffer allocated at that size.
//!    Its owner and mode are not checked, as no file the service reads is
//!    checked: the deployment's mount sets them;
//! 4. it holds one PEM section, `PRIVATE KEY` (unencrypted PKCS#8), and a
//!    `-----BEGIN` line of no other label (the PEM reader of the audit
//!    sink's and the admin listener's key files, narrowed to PKCS#8): an
//!    `EC PRIVATE KEY` or `ENCRYPTED PRIVATE KEY` section is refused, so is
//!    a second section;
//! 5. the key is an ECDSA key on the curve of the registered algorithm,
//!    P-256 or P-384, which `aws-lc-rs` parses and checks. A key on the
//!    other of the two curves is [`SigningKeyError::AlgorithmMismatch`],
//!    any other key [`SigningKeyError::InvalidKey`];
//! 6. its public key, as the DER `SubjectPublicKeyInfo` `aws-lc-rs` writes
//!    (the named curve and the uncompressed point), equals the row's
//!    `public_key` byte for byte.
//!
//! Which row signs, and that it is `active`, `enabled` and before
//! `valid_until`, is the caller's to read and to lock
//! (`docs/proposals/issuance-log.md`, "Issuance", step 1), as the
//! directory's configuration is. `activate_after` is enforced when the key
//! is promoted to `active`.
//!
//! # Signing
//!
//! In two steps, so that the issuance record holds the digest of what is
//! signed before the signature exists (the issuance log proposal,
//! "Issuance", steps 2 and 4):
//!
//! 1. [`SigningKey::encode`] consumes a [`Signable`] and gives its
//!    [`SigningInput`]: the JWS signing input under this key's `kid`, and
//!    its SHA-256 ([`SigningInput::sha256`], the record's
//!    `signing_input_sha256`);
//! 2. [`SigningInput::sign`] consumes that and gives the compact JWS, a
//!    [`SignedToken`], signed by the key that encoded it (the input borrows
//!    the key), only if the recorded digest it is given is its own.
//!
//! The record is inserted before the finalizer runs, and so before there is
//! a [`Signable`]: [`SigningKey::preview_sha256`] gives the digest from the
//! decision's proposed claims, the configured issuer and the policy
//! snapshot's ID, encoded as [`SigningKey::encode`] encodes the permit's.
//!
//! Nothing else here signs: no function takes bytes to sign, and only
//! [`SigningKey::encode`] makes a [`SigningInput`].
//!
//! [`SigningKey::encode`] (and the preview, which has no `alg` of its own
//! to check) refuses ([`EncodeError`]) what [`check_signable`]
//! leaves to the signer (the module docs of
//! [`skyoauth_core::issuance`]):
//!
//! - claims whose `alg` is not this key's algorithm, so the configured
//!   algorithm the core checked them against is the key's, at every
//!   signature (the decision record, "Crypto agility"): until the key and
//!   the configuration agree, the signer signs nothing;
//! - an empty `iss` or `aud`, which only an empty configured issuer or
//!   audience lets through;
//! - a member that is not UTF-8, by its claim name: bytes are never
//!   replaced.
//!
//! The protected header is `{"typ":"skyoauth-access+jwt","alg":A,"kid":K}`.
//! The claims are, in this order (that of token-profiles section 9 and of
//! the `wif` profile fixture; a verifier reads them as a set): `iss`,
//! `sub`, `act` (an object of `iss` and `sub`, in a delegation only),
//! `aud` (a string, TP-032), `scope` (the tokens joined by single spaces,
//! TP-034), `skyoauth_tenant`, `skyoauth_profile` `"wif"`,
//! `skyoauth_profile_version` `1`, `skyoauth_mode` (`"direct"` or
//! `"delegation"`), `skyoauth_grant`, `skyoauth_policy_revision`,
//! `skyoauth_constraints` (`version`, `authorization` `"allowlist"`, then
//! each dimension in the claims' order, its values an array in theirs),
//! `iat`, `nbf`, `exp` and `jti`. The three constants are the signer's
//! (TP-004, TP-040, TP-042; the decision record, V4, "Outside"); every
//! other value is the claims'. Strings are escaped as the audit envelope's
//! JCS strings are, with no whitespace between tokens; the header and the
//! claims are each unpadded base64url. The signature is the fixed-width
//! `R || S` of RFC 7518 section 3.4, 64 or 96 bytes.
//!
//! # Secrets
//!
//! An error names the kind of its failure and, for a claim, the claim's
//! name: never a path, the reference, the `kid`, a claim's value or a byte
//! of the key. `Debug` shows the `kid` and the algorithm of a
//! [`SigningKey`] or a [`KeyRegistration`], the `kid` of a
//! [`SigningInput`], and nothing of a [`SignedToken`], a bearer credential.
//! The private key is held only inside `aws-lc-rs`'s key pair, which
//! AWS-LC frees when the key is dropped. The one buffer the file is read
//! into is overwritten with zeros once the key is parsed, best effort
//! (`zeroize` is no dependency); the PEM reader's own buffers, its base64
//! text and the decoded DER, are not.
//!
//! # Not here
//!
//! - The issuer's signing surface in the algorithm registry
//!   ([`crate::algorithm_registry`]) and the `blocked` state of issuer keys
//!   (WP17).
//! - A bound on the token's size (T50.5) and the issuance record's frame
//!   check (the issuance log proposal, "Delivery and tamper detection").
//!
//! [`check_signable`]: skyoauth_core::issuance::check_signable

use std::{fmt, path::Path};

use aws_lc_rs::{
    encoding::AsDer as _,
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        EcdsaSigningAlgorithm, KeyPair as _,
    },
};
use sha2::{Digest as _, Sha256};
use skyoauth_core::exchange::Proposed;
use skyoauth_core::issuance::{Allowlist, ExchangeMode, Signable, WifClaims};
use skyoauth_core::opaque::{Issuer, PolicyRevisionId, ScopeToken, Seconds};
use tokio_rustls::rustls::pki_types::PrivateKeyDer;

use crate::audit_sink::pem_private_key;
use crate::config_file::read_secret_file;
use crate::jwk::{Algorithm, base64url};
use crate::persistence::registry::push_string;

/// The protected `typ` of an access token (TP-001, TP-012).
pub const ACCESS_TOKEN_TYP: &str = "skyoauth-access+jwt";

/// The largest signing key file, 4 KiB (inferred: a P-384 PKCS#8 key in
/// PEM, its public key included, is about 300 bytes).
pub const MAX_KEY_FILE_BYTES: usize = 4096;

/// The longest `kid`: `issuer_key_version.kid` holds at most 255 bytes.
const MAX_KID_BYTES: usize = 255;
/// The longest file name, 255 bytes (Linux's `NAME_MAX`).
const MAX_REFERENCE_BYTES: usize = 255;
/// The claim name a constraint's dimension name or value is refused under.
const CONSTRAINTS: &str = "skyoauth_constraints";

/// The two curves a key may sign on (U2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
}

impl Curve {
    /// The curve of the JWS algorithm named exactly `name`.
    fn of(name: &str) -> Option<Self> {
        match Algorithm::from_name(name)? {
            Algorithm::Es256 => Some(Self::P256),
            Algorithm::Es384 => Some(Self::P384),
            _ => None,
        }
    }

    fn algorithm(self) -> Algorithm {
        match self {
            Self::P256 => Algorithm::Es256,
            Self::P384 => Algorithm::Es384,
        }
    }

    fn signing(self) -> &'static EcdsaSigningAlgorithm {
        match self {
            Self::P256 => &ECDSA_P256_SHA256_FIXED_SIGNING,
            Self::P384 => &ECDSA_P384_SHA384_FIXED_SIGNING,
        }
    }

    fn other(self) -> Self {
        match self {
            Self::P256 => Self::P384,
            Self::P384 => Self::P256,
        }
    }
}

/// What an `issuer_key_version` row registers of the key the signer loads.
///
/// `Debug` shows the `kid` and the algorithm.
#[derive(Clone, Copy)]
pub struct KeyRegistration<'a> {
    /// `kid`.
    pub kid: &'a str,
    /// `algorithm`: `ES256` or `ES384`.
    pub algorithm: &'a str,
    /// `public_key`, a DER `SubjectPublicKeyInfo`.
    pub public_key: &'a [u8],
    /// `signing_key_reference`: the key file's name in the signing key
    /// directory.
    pub signing_key_reference: &'a str,
}

impl fmt::Debug for KeyRegistration<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRegistration")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// Why a signing key is not loaded. No variant holds a path, the reference,
/// the `kid` or a byte of the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningKeyError {
    /// The registered `kid` is empty or longer than 255 bytes.
    Kid,
    /// The registered algorithm is not `ES256` or `ES384`.
    UnsupportedAlgorithm,
    /// The signing key directory is not an absolute path.
    DirectoryNotAbsolute,
    /// `signing_key_reference` is not a plain file name.
    Reference,
    /// The key file cannot be read or is not a regular file.
    Unreadable,
    /// The key file is larger than [`MAX_KEY_FILE_BYTES`].
    TooLarge,
    /// The key file is not one PEM `PRIVATE KEY` (PKCS#8) section.
    NotPkcs8,
    /// The key is not a valid ECDSA P-256 or P-384 key.
    InvalidKey,
    /// The key is on the other curve than the registered algorithm's.
    AlgorithmMismatch,
    /// The key's public key is not the registered one.
    PublicKeyMismatch,
}

impl fmt::Display for SigningKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kid => write!(f, "the issuer key's kid must be 1 to {MAX_KID_BYTES} bytes"),
            Self::UnsupportedAlgorithm => {
                f.write_str("the issuer key's algorithm must be ES256 or ES384")
            }
            Self::DirectoryNotAbsolute => {
                f.write_str("the signing key directory must be an absolute path")
            }
            Self::Reference => write!(
                f,
                "the issuer key's signing key reference must be a plain file name of 1 to \
                 {MAX_REFERENCE_BYTES} bytes: neither '.' nor '..', and no '/', '\\' or NUL"
            ),
            Self::Unreadable => {
                f.write_str("the signing key file cannot be read or is not a regular file")
            }
            Self::TooLarge => write!(
                f,
                "the signing key file is larger than {MAX_KEY_FILE_BYTES} bytes"
            ),
            Self::NotPkcs8 => f.write_str(
                "the signing key file must hold exactly one PEM PRIVATE KEY (unencrypted \
                 PKCS#8) section and no other section",
            ),
            Self::InvalidKey => {
                f.write_str("the signing key file does not hold a valid ECDSA P-256 or P-384 key")
            }
            Self::AlgorithmMismatch => {
                f.write_str("the signing key is not a key of the issuer key's algorithm")
            }
            Self::PublicKeyMismatch => {
                f.write_str("the signing key's public key is not the issuer key's public key")
            }
        }
    }
}

impl std::error::Error for SigningKeyError {}

/// Why a [`Signable`] is not encoded. A claim is named, its value never.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    /// The claims' `alg` is not the signing key's algorithm.
    Algorithm,
    /// `iss` is empty.
    EmptyIssuer,
    /// `aud` is empty.
    EmptyAudience,
    /// The named claim holds bytes that are not UTF-8 (a constraint's
    /// dimension name or value is named `skyoauth_constraints`, and `act`'s
    /// members `act`).
    NotUtf8(&'static str),
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Algorithm => f.write_str("the claims' alg is not the signing key's algorithm"),
            Self::EmptyIssuer => f.write_str("the issuer is empty"),
            Self::EmptyAudience => f.write_str("the audience is empty"),
            Self::NotUtf8(claim) => write!(f, "claim \"{claim}\" is not UTF-8"),
        }
    }
}

impl std::error::Error for EncodeError {}

/// Why a [`SigningInput`] is not signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignError {
    /// The recorded digest is not the signing input's.
    Digest,
    /// `aws-lc-rs` made no signature.
    Signature,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Digest => "the signing input is not the recorded one",
            Self::Signature => "the signature could not be made",
        })
    }
}

impl std::error::Error for SignError {}

/// An issuer key's private half, loaded and checked against its
/// registration (see the module docs, "The key").
///
/// `Debug` shows the `kid` and the algorithm.
pub struct SigningKey {
    kid: String,
    curve: Curve,
    pair: EcdsaKeyPair,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .field("algorithm", &self.curve.algorithm())
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Loads the key `registration` names from `directory`, the signing key
    /// directory, and checks it (see the module docs, "The key"). The read
    /// blocks, so call it before serving or off the runtime's workers.
    ///
    /// # Errors
    ///
    /// The first [`SigningKeyError`] of the module docs' order.
    pub fn load(
        directory: &Path,
        registration: &KeyRegistration<'_>,
    ) -> Result<Self, SigningKeyError> {
        Self::load_with(directory, registration, |path| {
            read_secret_file(path, MAX_KEY_FILE_BYTES)
        })
    }

    /// [`SigningKey::load`] with the reader of the key file passed in:
    /// `None` means the file cannot be read, and a reader returns at most
    /// one byte more than [`MAX_KEY_FILE_BYTES`].
    fn load_with(
        directory: &Path,
        registration: &KeyRegistration<'_>,
        read: impl FnOnce(&Path) -> Option<Vec<u8>>,
    ) -> Result<Self, SigningKeyError> {
        if registration.kid.is_empty() || registration.kid.len() > MAX_KID_BYTES {
            return Err(SigningKeyError::Kid);
        }
        let curve =
            Curve::of(registration.algorithm).ok_or(SigningKeyError::UnsupportedAlgorithm)?;
        if !directory.is_absolute() {
            return Err(SigningKeyError::DirectoryNotAbsolute);
        }
        let name = registration.signing_key_reference;
        if !is_plain_file_name(name) {
            return Err(SigningKeyError::Reference);
        }
        let mut bytes = read(&directory.join(name)).ok_or(SigningKeyError::Unreadable)?;
        let pair = key_pair(curve, &bytes);
        bytes.fill(0);
        std::hint::black_box(&bytes);
        let pair = pair?;
        let public = pair
            .public_key()
            .as_der()
            .map_err(|_| SigningKeyError::InvalidKey)?;
        if public.as_ref() != registration.public_key {
            return Err(SigningKeyError::PublicKeyMismatch);
        }
        Ok(Self {
            kid: registration.kid.to_owned(),
            curve,
            pair,
        })
    }

    /// The registered `kid`, the header's.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The key's algorithm, `ES256` or `ES384`.
    pub fn algorithm(&self) -> Algorithm {
        self.curve.algorithm()
    }

    /// The signing input of `signable` under this key (see the module docs,
    /// "Signing"), which consumes it.
    ///
    /// # Errors
    ///
    /// An [`EncodeError`]: the claims' `alg` is not this key's algorithm,
    /// `iss` or `aud` is empty, or a member is not UTF-8, checked in this
    /// order and the members in the claims' order.
    pub fn encode(&self, signable: Signable) -> Result<SigningInput<'_>, EncodeError> {
        self.input(signable.claims())
    }

    /// The SHA-256 of the signing input that [`SigningKey::encode`] gives
    /// for the permit the finalizer makes of `proposed`, with `issuer` as
    /// `iss` and `snapshot` as the policy revision: the issuance record's
    /// digest, before there is a permit (see the module docs, "Signing").
    /// Nothing can be signed from it.
    ///
    /// # Errors
    ///
    /// The [`EncodeError`] of an empty `iss` or `aud`, or of a member that
    /// is not UTF-8.
    pub fn preview_sha256(
        &self,
        proposed: &Proposed,
        issuer: &Issuer,
        snapshot: &PolicyRevisionId,
    ) -> Result<[u8; 32], EncodeError> {
        let claims = Claims::of_proposed(proposed, issuer, snapshot);
        let text = signing_input(&claims, &self.kid, self.curve.algorithm())?;
        Ok(sha256_of(&text))
    }

    /// The signing input of `claims` under this key.
    fn input(&self, claims: &WifClaims) -> Result<SigningInput<'_>, EncodeError> {
        let algorithm = self.curve.algorithm();
        if claims.alg.as_slice() != algorithm.name().as_bytes() {
            return Err(EncodeError::Algorithm);
        }
        let text = signing_input(&Claims::of(claims), &self.kid, algorithm)?;
        let sha256 = sha256_of(&text);
        Ok(SigningInput {
            key: self,
            text,
            sha256,
        })
    }
}

fn sha256_of(text: &str) -> [u8; 32] {
    let mut sha256 = [0; 32];
    sha256.copy_from_slice(&Sha256::digest(text.as_bytes()));
    sha256
}

/// The claims as the encoding reads them, borrowed from a permit's
/// [`WifClaims`] or from a decision's proposed claims.
struct Claims<'a> {
    iss: &'a [u8],
    sub: &'a [u8],
    /// `act`'s `iss` and `sub`.
    act: Option<(&'a [u8], &'a [u8])>,
    aud: &'a [u8],
    scope: &'a [ScopeToken],
    tenant: &'a [u8],
    mode: &'a ExchangeMode,
    grant: &'a [u8],
    policy_revision: &'a [u8],
    constraints: &'a Allowlist,
    iat: &'a Seconds,
    nbf: &'a Seconds,
    exp: &'a Seconds,
    jti: &'a [u8],
}

impl<'a> Claims<'a> {
    fn of(claims: &'a WifClaims) -> Self {
        Self {
            iss: &claims.iss.bytes,
            sub: &claims.sub.bytes,
            act: claims
                .act
                .as_ref()
                .map(|act| (act.iss.bytes.as_slice(), act.sub.bytes.as_slice())),
            aud: &claims.aud.bytes,
            scope: &claims.scope,
            tenant: &claims.tenant.bytes,
            mode: &claims.mode,
            grant: &claims.grant.bytes,
            policy_revision: &claims.policy_revision.bytes,
            constraints: &claims.constraints,
            iat: &claims.iat,
            nbf: &claims.nbf,
            exp: &claims.exp,
            jti: &claims.jti.bytes,
        }
    }

    /// As the core's finalizer makes a permit's claims of `proposed`: in a
    /// delegation, `act` is the issuer and the workload.
    fn of_proposed(
        proposed: &'a Proposed,
        issuer: &'a Issuer,
        snapshot: &'a PolicyRevisionId,
    ) -> Self {
        Self {
            iss: &issuer.bytes,
            sub: &proposed.sub.bytes,
            act: match proposed.mode {
                ExchangeMode::Direct => None,
                ExchangeMode::Delegation => {
                    Some((issuer.bytes.as_slice(), proposed.workload.bytes.as_slice()))
                }
            },
            aud: &proposed.aud.bytes,
            scope: &proposed.scope,
            tenant: &proposed.tenant.bytes,
            mode: &proposed.mode,
            grant: &proposed.grant.bytes,
            policy_revision: &snapshot.bytes,
            constraints: &proposed.constraints,
            iat: &proposed.iat,
            nbf: &proposed.nbf,
            exp: &proposed.exp,
            jti: &proposed.jti.bytes,
        }
    }
}

/// The JWS signing input of one [`Signable`] under one [`SigningKey`],
/// which it borrows: what [`SigningInput::sign`] signs.
///
/// `Debug` shows the `kid` only.
pub struct SigningInput<'k> {
    key: &'k SigningKey,
    /// The encoded header, `.`, the encoded claims.
    text: String,
    sha256: [u8; 32],
}

impl fmt::Debug for SigningInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningInput")
            .field("kid", &self.key.kid)
            .finish_non_exhaustive()
    }
}

impl SigningInput<'_> {
    /// The SHA-256 of the signing input, the issuance record's
    /// `signing_input_sha256`.
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// The `kid` of the key that signs it, the header's.
    pub fn kid(&self) -> &str {
        &self.key.kid
    }

    /// The compact JWS: the signing input, `.`, and the key's signature over
    /// it in unpadded base64url. `recorded` is the digest the issuance
    /// record holds. Consumes the input.
    ///
    /// # Errors
    ///
    /// [`SignError::Digest`], with nothing signed, when `recorded` is not
    /// [`SigningInput::sha256`]; [`SignError::Signature`] when `aws-lc-rs`
    /// makes no signature.
    pub fn sign(self, recorded: &[u8; 32]) -> Result<SignedToken, SignError> {
        if *recorded != self.sha256 {
            return Err(SignError::Digest);
        }
        // `EcdsaKeyPair::sign` ignores its random source argument: AWS-LC
        // draws the nonce itself.
        let signature = self
            .key
            .pair
            .sign(&SystemRandom::new(), self.text.as_bytes())
            .map_err(|_| SignError::Signature)?;
        let mut token = self.text;
        token.push('.');
        token.push_str(&base64url::encode(signature.as_ref()));
        Ok(SignedToken(token))
    }
}

/// A signed access token, the compact JWS. `Debug` shows nothing of it: it
/// is a bearer credential.
pub struct SignedToken(String);

impl fmt::Debug for SignedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SignedToken").finish_non_exhaustive()
    }
}

impl SignedToken {
    /// The compact JWS.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The compact JWS, owned.
    pub fn into_string(self) -> String {
        self.0
    }
}

/// Whether `name` is a plain file name: 1 to [`MAX_REFERENCE_BYTES`] bytes,
/// neither `.` nor `..`, with no `/`, `\` or NUL. An enrollment
/// ([`crate::admin::issuer_key`]) takes only a reference that is one.
pub(crate) fn is_plain_file_name(name: &str) -> bool {
    (1..=MAX_REFERENCE_BYTES).contains(&name.len())
        && name != "."
        && name != ".."
        && !name.bytes().any(|byte| matches!(byte, b'/' | b'\\' | 0))
}

/// The key pair of the PEM file `pem` on `curve`.
fn key_pair(curve: Curve, pem: &[u8]) -> Result<EcdsaKeyPair, SigningKeyError> {
    if pem.len() > MAX_KEY_FILE_BYTES {
        return Err(SigningKeyError::TooLarge);
    }
    let Some(PrivateKeyDer::Pkcs8(der)) = pem_private_key(pem) else {
        return Err(SigningKeyError::NotPkcs8);
    };
    let der = der.secret_pkcs8_der();
    if let Ok(pair) = EcdsaKeyPair::from_pkcs8(curve.signing(), der) {
        return Ok(pair);
    }
    match EcdsaKeyPair::from_pkcs8(curve.other().signing(), der) {
        Ok(_) => Err(SigningKeyError::AlgorithmMismatch),
        Err(_) => Err(SigningKeyError::InvalidKey),
    }
}

/// `bytes` as text, or the refusal naming `claim`.
fn text<'b>(bytes: &'b [u8], claim: &'static str) -> Result<&'b str, EncodeError> {
    std::str::from_utf8(bytes).map_err(|_| EncodeError::NotUtf8(claim))
}

/// Starts the member `name` of the object `out` is writing.
fn member(out: &mut String, name: &str) {
    if !out.ends_with('{') {
        out.push(',');
    }
    push_string(out, name);
    out.push(':');
}

/// The member `name`, the string of `bytes`, refused under `claim`.
fn string_member(
    out: &mut String,
    name: &str,
    bytes: &[u8],
    claim: &'static str,
) -> Result<(), EncodeError> {
    member(out, name);
    push_string(out, text(bytes, claim)?);
    Ok(())
}

/// The protected header (see the module docs, "Signing").
fn header(kid: &str, algorithm: Algorithm) -> String {
    let mut out = String::from("{");
    member(&mut out, "typ");
    push_string(&mut out, ACCESS_TOKEN_TYP);
    member(&mut out, "alg");
    push_string(&mut out, algorithm.name());
    member(&mut out, "kid");
    push_string(&mut out, kid);
    out.push('}');
    out
}

/// The claims set (see the module docs, "Signing").
fn payload(claims: &Claims<'_>) -> Result<String, EncodeError> {
    let mut out = String::from("{");
    string_member(&mut out, "iss", claims.iss, "iss")?;
    string_member(&mut out, "sub", claims.sub, "sub")?;
    if let Some((iss, sub)) = claims.act {
        member(&mut out, "act");
        out.push('{');
        string_member(&mut out, "iss", iss, "act")?;
        string_member(&mut out, "sub", sub, "act")?;
        out.push('}');
    }
    string_member(&mut out, "aud", claims.aud, "aud")?;
    let mut scope = String::new();
    for (index, token) in claims.scope.iter().enumerate() {
        if index > 0 {
            scope.push(' ');
        }
        scope.push_str(text(&token.bytes, "scope")?);
    }
    member(&mut out, "scope");
    push_string(&mut out, &scope);
    string_member(
        &mut out,
        "skyoauth_tenant",
        claims.tenant,
        "skyoauth_tenant",
    )?;
    member(&mut out, "skyoauth_profile");
    push_string(&mut out, "wif");
    member(&mut out, "skyoauth_profile_version");
    out.push('1');
    member(&mut out, "skyoauth_mode");
    push_string(
        &mut out,
        match claims.mode {
            ExchangeMode::Direct => "direct",
            ExchangeMode::Delegation => "delegation",
        },
    );
    string_member(&mut out, "skyoauth_grant", claims.grant, "skyoauth_grant")?;
    string_member(
        &mut out,
        "skyoauth_policy_revision",
        claims.policy_revision,
        "skyoauth_policy_revision",
    )?;
    member(&mut out, CONSTRAINTS);
    out.push('{');
    member(&mut out, "version");
    out.push_str(&claims.constraints.version.to_string());
    member(&mut out, "authorization");
    push_string(&mut out, "allowlist");
    for dimension in &claims.constraints.dimensions {
        member(&mut out, text(&dimension.name.bytes, CONSTRAINTS)?);
        out.push('[');
        for (index, value) in dimension.values.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            push_string(&mut out, text(&value.bytes, CONSTRAINTS)?);
        }
        out.push(']');
    }
    out.push('}');
    for (name, seconds) in [
        ("iat", claims.iat),
        ("nbf", claims.nbf),
        ("exp", claims.exp),
    ] {
        member(&mut out, name);
        out.push_str(&seconds.0.to_string());
    }
    string_member(&mut out, "jti", claims.jti, "jti")?;
    out.push('}');
    Ok(out)
}

/// The JWS signing input of `claims` under the key `kid` of `algorithm`
/// (see the module docs, "Signing").
fn signing_input(
    claims: &Claims<'_>,
    kid: &str,
    algorithm: Algorithm,
) -> Result<String, EncodeError> {
    if claims.iss.is_empty() {
        return Err(EncodeError::EmptyIssuer);
    }
    if claims.aud.is_empty() {
        return Err(EncodeError::EmptyAudience);
    }
    let payload = payload(claims)?;
    let mut input = base64url::encode(header(kid, algorithm).as_bytes());
    input.push('.');
    input.push_str(&base64url::encode(payload.as_bytes()));
    Ok(input)
}

#[cfg(test)]
mod tests;
