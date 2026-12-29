//! The remote client's PKCS#11 key source (`--key-source pkcs11`,
//! `docs/proposals/operator-cli-pkcs11.md`; S9c's adapter): the client's
//! private key stays on a token and signs each handshake there, never
//! exported, never replaced by a key file.
//!
//! # Opening the key ([`Pkcs11Key::open`])
//!
//! In this order, each step's refusal naming its flag, before any
//! connection:
//!
//! 1. `--pkcs11-module`: the file is checked (`super::credential`'s
//!    `check_module`: a regular file, not a symbolic link, owned by root or
//!    the effective user, not writable by its group or others), with no
//!    search of any path; a failure is exit 3.
//! 2. `--pkcs11-pin-file`: read as the key file is (`read_pin`), the PIN
//!    held in a `secrecy` string wiped on drop; a failure is exit 3, a PIN
//!    that is not one line exit 1.
//! 3. The module is loaded and initialized: it runs inside this process
//!    with its privileges. Every later refusal is exit 1, and from here
//!    on the module is finalized on every path, after its session (if
//!    any) is closed, once the key is dropped or a step refuses.
//! 4. `--pkcs11-token`: exactly one present token has the label.
//! 5. One read-only session, and one login as the user with the PIN, tried
//!    once: a refused PIN is never retried, since a retry could lock the
//!    token. The PIN is dropped, so wiped, right after the login.
//! 6. `--pkcs11-object`: exactly one private key object and exactly one
//!    public key object have the label; both are Ed25519 (`CKK_EC_EDWARDS`
//!    on edwards25519) or both ECDSA P-256 (`CKK_EC` on `secp256r1`); the
//!    private one may sign (`CKA_SIGN`); when both have a `CKA_ID` that is
//!    not empty, the two are equal. The canonical `SubjectPublicKeyInfo`
//!    (tasks §13) is built from the public object's `CKA_EC_PARAMS` and
//!    `CKA_EC_POINT` (a token need not give `CKA_PUBLIC_KEY_INFO`), and
//!    must then match the first `--cert` certificate (`super::tls`,
//!    `ClientTls::with_pkcs11`).
//! 7. The two objects are one key pair: the private one signs a fixed test
//!    message, and the signature must verify with the public key (with
//!    `aws-lc-rs`). The label alone does not tie them together.
//!
//! # Signing
//!
//! The one session and its login serve the whole process; each handshake
//! signs once: Ed25519 with `CKM_EDDSA` over the handshake's message, ECDSA
//! with `CKM_ECDSA` over its SHA-256, computed here, the token's `r || s`
//! encoded here as the DER signature TLS sends. A signing failure ends the
//! handshake with [`SignerFailed`], whose fixed text names
//! `--pkcs11-object`.
//!
//! # Redaction
//!
//! No error holds the PIN, a label, a path or a byte the token returned:
//! each is a `CredentialError` of a flag and a fixed problem, or
//! [`SignerFailed`]. [`Pkcs11Key`] prints its type's name only. The
//! `cryptoki` crate reports a few failures through the `log` facade; the
//! binary installs no logger, so nothing of them is written, and none of
//! them carries the PIN.

use std::{
    fmt,
    path::Path,
    sync::{Arc, Mutex},
};

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey, VerificationAlgorithm,
};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    error::{Error as TokenError, RvError},
    mechanism::{
        Mechanism,
        eddsa::{EddsaParams, EddsaSignatureScheme},
    },
    object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle},
    session::{Session, UserType},
};
use rustls::sign::{Signer, SigningKey};
use rustls::{OtherError, SignatureAlgorithm, SignatureScheme, pki_types::SubjectPublicKeyInfoDer};
use sha2::{Digest as _, Sha256};

use super::{
    credential::{self, ContentProblem, CredentialError, CredentialFlag},
    der::KeyKind,
    tls::{ED25519_SPKI_PREFIX, P256_SPKI_PREFIX, canonical_kind},
};

/// `CKA_EC_PARAMS` of edwards25519: the OID 1.3.101.112.
const ED25519_OID: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];

/// `CKA_EC_PARAMS` of edwards25519 as PKCS#11 3.0 also allows it: the
/// printable string `edwards25519`.
const ED25519_NAME: [u8; 14] = [
    0x13, 0x0c, b'e', b'd', b'w', b'a', b'r', b'd', b's', b'2', b'5', b'5', b'1', b'9',
];

/// `CKA_EC_PARAMS` of P-256: the OID 1.2.840.10045.3.1.7.
const P256_OID: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// The bytes of an Ed25519 public key.
const ED25519_KEY_BYTES: usize = 32;

/// The bytes of an uncompressed P-256 point.
const P256_POINT_BYTES: usize = 65;

/// The bytes of a P-256 coordinate, and of each half of the token's
/// ECDSA signature (`r || s`).
const P256_SCALAR_BYTES: usize = 32;

/// The bytes of an Ed25519 signature.
const ED25519_SIGNATURE_BYTES: usize = 64;

/// The DER tags the signature's encoding uses, and the OCTET STRING's that
/// may wrap `CKA_EC_POINT`.
const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;

/// The test message the private key object signs at the open, verified
/// with the public key object's key ([`Pkcs11Key::open`], step 7). A TLS
/// 1.3 handshake signature covers 64 spaces and a context string first, so
/// this signature can never stand for one.
const PROBE: &[u8] = b"skyoauth-operator: the PKCS#11 key pair check";

/// The client's key on a PKCS#11 token: the module's context with the
/// logged-in session, the private key object's handle, its kind and its
/// canonical public key. Once the last of it and of its signers is
/// dropped, the session is closed and then the module finalized
/// (its private `Started`). `Debug` prints the type's name only.
pub struct Pkcs11Key {
    token: Arc<Token>,
    kind: KeyKind,
    spki: Vec<u8>,
}

/// The module and session the whole process signs with, and the private
/// key object.
struct Token {
    started: Mutex<Started>,
    key: ObjectHandle,
}

/// The module's context, initialized, and its one session once opened.
/// Dropping it closes the session (`C_CloseSession`, the session's own
/// drop), then finalizes the module (`C_Finalize`): on every path once the
/// module is initialized, a refusal's included. `cryptoki`'s context has no
/// drop of its own that finalizes: it is a shared handle to the loaded
/// library, unloaded when its last clone (the session holds one) is
/// dropped.
struct Started {
    session: Option<Session>,
    context: Pkcs11,
}

impl Drop for Started {
    fn drop(&mut self) {
        drop(self.session.take());
        // `finalize` takes the context by value: a clone of the handle,
        // the module still loaded until the field is dropped. A failure to
        // finalize changes nothing the command did: it is not reported.
        let _ = self.context.clone().finalize();
    }
}

impl fmt::Debug for Pkcs11Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pkcs11Key(..)")
    }
}

fn refused(flag: CredentialFlag, problem: ContentProblem) -> CredentialError {
    CredentialError::Refused { flag, problem }
}

impl Pkcs11Key {
    /// Opens the key `object` (`--pkcs11-object`) of the token `token`
    /// (`--pkcs11-token`) through the module at `module`
    /// (`--pkcs11-module`), logged in with the PIN of the file at
    /// `pin_file` (`--pkcs11-pin-file`), in the order of the module's
    /// documentation.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Io`] (exit 3) of `--pkcs11-module` or
    /// `--pkcs11-pin-file` when its file is not as required;
    /// [`CredentialError::Refused`] (exit 1) of the flag whose step failed
    /// otherwise.
    pub fn open(
        module: &Path,
        token: &str,
        object: &str,
        pin_file: &Path,
    ) -> Result<Self, CredentialError> {
        credential::check_module(module)?;
        let pin = credential::read_pin(pin_file)?;
        let module_failed = |_| refused(CredentialFlag::Pkcs11Module, ContentProblem::ModuleFailed);
        let context = Pkcs11::new(module).map_err(|_| {
            refused(
                CredentialFlag::Pkcs11Module,
                ContentProblem::ModuleNotLoadable,
            )
        })?;
        context
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(module_failed)?;
        // From here on, every return finalizes the module (`Started`'s
        // drop), after closing the session once there is one.
        let mut started = Started {
            session: None,
            context,
        };
        let mut found = Vec::new();
        for slot in started
            .context
            .get_slots_with_token()
            .map_err(module_failed)?
        {
            if started
                .context
                .get_token_info(slot)
                .map_err(module_failed)?
                .label()
                == token
            {
                found.push(slot);
            }
        }
        let slot = match found.as_slice() {
            [slot] => *slot,
            [] => {
                return Err(refused(
                    CredentialFlag::Pkcs11Token,
                    ContentProblem::TokenNotFound,
                ));
            }
            _ => {
                return Err(refused(
                    CredentialFlag::Pkcs11Token,
                    ContentProblem::TokenNotUnique,
                ));
            }
        };
        let session =
            started
                .session
                .insert(started.context.open_ro_session(slot).map_err(|_| {
                    refused(CredentialFlag::Pkcs11Token, ContentProblem::SessionRefused)
                })?);
        let login = session.login(UserType::User, Some(&pin));
        drop(pin);
        login.map_err(|error| {
            refused(
                CredentialFlag::Pkcs11PinFile,
                match error {
                    TokenError::Pkcs11(RvError::PinIncorrect, _) => ContentProblem::PinIncorrect,
                    TokenError::Pkcs11(RvError::PinLocked, _) => ContentProblem::PinLocked,
                    _ => ContentProblem::LoginRefused,
                },
            )
        })?;
        let (key, kind, spki) = key_pair(session, object)?;
        Ok(Self {
            token: Arc::new(Token {
                started: Mutex::new(started),
                key,
            }),
            kind,
            spki,
        })
    }

    /// The scheme the key signs with.
    const fn scheme(&self) -> SignatureScheme {
        match self.kind {
            KeyKind::Ed25519 => SignatureScheme::ED25519,
            KeyKind::EcdsaP256 => SignatureScheme::ECDSA_NISTP256_SHA256,
        }
    }
}

impl SigningKey for Pkcs11Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = self.scheme();
        offered.contains(&scheme).then(|| {
            Box::new(TokenSigner {
                token: Arc::clone(&self.token),
                kind: self.kind,
                scheme,
            }) as Box<dyn Signer>
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self.kind {
            KeyKind::Ed25519 => SignatureAlgorithm::ED25519,
            KeyKind::EcdsaP256 => SignatureAlgorithm::ECDSA,
        }
    }
}

/// The private key object of `label`, its kind and its canonical
/// `SubjectPublicKeyInfo`, from the private and public key objects of that
/// label (step 6).
fn key_pair(
    session: &Session,
    label: &str,
) -> Result<(ObjectHandle, KeyKind, Vec<u8>), CredentialError> {
    let flag = CredentialFlag::Pkcs11Object;
    let unreadable = |_| refused(flag, ContentProblem::ObjectUnreadable);
    let one = |class, missing, second| {
        let found = session
            .find_objects(&[
                Attribute::Class(class),
                Attribute::Label(label.as_bytes().to_vec()),
            ])
            .map_err(unreadable)?;
        match found.as_slice() {
            [object] => Ok(*object),
            [] => Err(refused(flag, missing)),
            _ => Err(refused(flag, second)),
        }
    };
    let private = one(
        ObjectClass::PRIVATE_KEY,
        ContentProblem::PrivateKeyNotFound,
        ContentProblem::PrivateKeyNotUnique,
    )?;
    let public = one(
        ObjectClass::PUBLIC_KEY,
        ContentProblem::PublicKeyNotFound,
        ContentProblem::PublicKeyNotUnique,
    )?;
    let private_attributes = session
        .get_attributes(
            private,
            &[
                AttributeType::KeyType,
                AttributeType::EcParams,
                AttributeType::Sign,
                AttributeType::Id,
            ],
        )
        .map_err(unreadable)?;
    let public_attributes = session
        .get_attributes(
            public,
            &[
                AttributeType::KeyType,
                AttributeType::EcParams,
                AttributeType::EcPoint,
                AttributeType::Id,
            ],
        )
        .map_err(unreadable)?;
    let private_kind =
        kind_of(&private_attributes).ok_or_else(|| kind_problem(&private_attributes))?;
    let public_kind =
        kind_of(&public_attributes).ok_or_else(|| kind_problem(&public_attributes))?;
    if private_kind != public_kind {
        return Err(refused(flag, ContentProblem::ObjectKind));
    }
    let may_sign = private_attributes
        .iter()
        .find_map(|attribute| match attribute {
            Attribute::Sign(sign) => Some(*sign),
            _ => None,
        })
        .ok_or_else(|| refused(flag, ContentProblem::ObjectUnreadable))?;
    if !may_sign {
        return Err(refused(flag, ContentProblem::NotForSigning));
    }
    if let (Some(private_id), Some(public_id)) =
        (id_of(&private_attributes), id_of(&public_attributes))
        && private_id != public_id
    {
        return Err(refused(flag, ContentProblem::ObjectIdMismatch));
    }
    let point = public_attributes
        .iter()
        .find_map(|attribute| match attribute {
            Attribute::EcPoint(point) => Some(point.as_slice()),
            _ => None,
        })
        .ok_or_else(|| refused(flag, ContentProblem::ObjectUnreadable))?;
    let spki = spki_of(public_kind, point)
        .filter(|spki| canonical_kind(spki) == Some(public_kind))
        .ok_or_else(|| refused(flag, ContentProblem::PublicKeyForm))?;
    // Step 7: the two objects are one key pair. The label alone does not
    // say so: a private key of one pair beside the public key of another
    // would otherwise fail only in the handshake, as the server's refusal.
    let probe = token_signature(session, private, public_kind, PROBE)
        .ok_or_else(|| refused(flag, ContentProblem::ProbeNotSigned))?;
    if !verifies(public_kind, &spki, PROBE, &probe) {
        return Err(refused(flag, ContentProblem::PairMismatch));
    }
    Ok((private, public_kind, spki))
}

/// The `CKA_ID` of a key object of `attributes`, if it has one that is
/// not empty.
fn id_of(attributes: &[Attribute]) -> Option<&[u8]> {
    attributes.iter().find_map(|attribute| match attribute {
        Attribute::Id(id) if !id.is_empty() => Some(id.as_slice()),
        _ => None,
    })
}

/// Whether `signature`, as TLS sends it (DER for ECDSA), is `message`'s
/// signature by the key of the canonical `SubjectPublicKeyInfo` `spki` of
/// kind `kind`.
fn verifies(kind: KeyKind, spki: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (algorithm, prefix): (&'static dyn VerificationAlgorithm, usize) = match kind {
        KeyKind::Ed25519 => (&ED25519, ED25519_SPKI_PREFIX.len()),
        KeyKind::EcdsaP256 => (&ECDSA_P256_SHA256_ASN1, P256_SPKI_PREFIX.len()),
    };
    spki.get(prefix..).is_some_and(|key| {
        UnparsedPublicKey::new(algorithm, key)
            .verify(message, signature)
            .is_ok()
    })
}

/// The refusal of a key object whose kind [`kind_of`] did not find: its
/// attributes unreadable when its key type is missing, or its curve for an
/// elliptic curve key; else its kind refused (an RSA key has no curve).
fn kind_problem(attributes: &[Attribute]) -> CredentialError {
    let key_type = attributes.iter().find_map(|attribute| match attribute {
        Attribute::KeyType(key_type) => Some(*key_type),
        _ => None,
    });
    let has_params = attributes
        .iter()
        .any(|attribute| attribute.attribute_type() == AttributeType::EcParams);
    let problem = match key_type {
        None => ContentProblem::ObjectUnreadable,
        Some(key_type)
            if (key_type == KeyType::EC || key_type == KeyType::EC_EDWARDS) && !has_params =>
        {
            ContentProblem::ObjectUnreadable
        }
        Some(_) => ContentProblem::ObjectKind,
    };
    refused(CredentialFlag::Pkcs11Object, problem)
}

/// The kind of a key object of `attributes`: `CKK_EC_EDWARDS` on
/// edwards25519, or `CKK_EC` on P-256; `None` for any other.
fn kind_of(attributes: &[Attribute]) -> Option<KeyKind> {
    let key_type = attributes.iter().find_map(|attribute| match attribute {
        Attribute::KeyType(key_type) => Some(*key_type),
        _ => None,
    })?;
    let params = attributes.iter().find_map(|attribute| match attribute {
        Attribute::EcParams(params) => Some(params.as_slice()),
        _ => None,
    })?;
    if key_type == KeyType::EC_EDWARDS && (params == ED25519_OID || params == ED25519_NAME) {
        Some(KeyKind::Ed25519)
    } else if key_type == KeyType::EC && params == P256_OID {
        Some(KeyKind::EcdsaP256)
    } else {
        None
    }
}

/// The canonical `SubjectPublicKeyInfo` of a `kind` key whose
/// `CKA_EC_POINT` is `point`: the key, or the point, in a DER OCTET STRING
/// (as PKCS#11 specifies it) or bare (as some tokens give it), told apart
/// by its length.
fn spki_of(kind: KeyKind, point: &[u8]) -> Option<Vec<u8>> {
    let (prefix, length): (&[u8], usize) = match kind {
        KeyKind::Ed25519 => (&ED25519_SPKI_PREFIX, ED25519_KEY_BYTES),
        KeyKind::EcdsaP256 => (&P256_SPKI_PREFIX, P256_POINT_BYTES),
    };
    let key = if point.len() == length {
        point
    } else {
        match point {
            [OCTET_STRING, wrapped, key @ ..]
                if usize::from(*wrapped) == length && key.len() == length =>
            {
                key
            }
            _ => return None,
        }
    };
    Some([prefix, key].concat())
}

/// The signer of one handshake: the token's session, borrowed for the
/// one signature.
struct TokenSigner {
    token: Arc<Token>,
    kind: KeyKind,
    scheme: SignatureScheme,
}

impl fmt::Debug for TokenSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenSigner(..)")
    }
}

impl Signer for TokenSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let started = self
            .token
            .started
            .lock()
            .map_err(|_| SignerFailed::error())?;
        started
            .session
            .as_ref()
            .and_then(|session| token_signature(session, self.token.key, self.kind, message))
            .ok_or_else(SignerFailed::error)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// The signature, as TLS sends it, of `message` by the private key object
/// `key` of kind `kind` in `session`: Ed25519 with `CKM_EDDSA` over the
/// message, ECDSA with `CKM_ECDSA` over its SHA-256, the token's `r || s`
/// encoded as DER. `None` when the token fails or answers another length.
fn token_signature(
    session: &Session,
    key: ObjectHandle,
    kind: KeyKind,
    message: &[u8],
) -> Option<Vec<u8>> {
    match kind {
        KeyKind::Ed25519 => session
            .sign(
                &Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure)),
                key,
                message,
            )
            .ok()
            .filter(|signature| signature.len() == ED25519_SIGNATURE_BYTES),
        KeyKind::EcdsaP256 => session
            .sign(&Mechanism::Ecdsa, key, &Sha256::digest(message))
            .ok()
            .and_then(|signature| ecdsa_der(&signature)),
    }
}

/// The DER `ECDSA-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`) of the
/// token's P-256 signature `raw`, `r || s` of 32 bytes each; `None` for
/// another length.
fn ecdsa_der(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() != 2 * P256_SCALAR_BYTES {
        return None;
    }
    let (r, s) = raw.split_at(P256_SCALAR_BYTES);
    let body = [der_integer(r), der_integer(s)].concat();
    let length = u8::try_from(body.len())
        .ok()
        .filter(|length| *length < 0x80)?;
    Some([&[SEQUENCE, length][..], &body].concat())
}

/// The DER INTEGER of the unsigned big-endian `value` (not empty): its
/// leading zero bytes dropped but the last, a zero byte put back before a
/// first byte of high bit set.
fn der_integer(value: &[u8]) -> Vec<u8> {
    let start = value
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(value.len() - 1);
    let digits = &value[start..];
    let pad: &[u8] = if digits[0] & 0x80 == 0 { &[] } else { &[0] };
    // At most 33 bytes: a P-256 scalar and its pad.
    let length = u8::try_from(pad.len() + digits.len()).unwrap_or(u8::MAX);
    [&[INTEGER, length][..], pad, digits].concat()
}

/// The token did not sign a handshake (`--pkcs11-object`): its session
/// failed, the module refused, or the signature was not of the key's
/// length. A fixed text, nothing of the token's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerFailed;

impl SignerFailed {
    /// The handshake's error of it.
    fn error() -> rustls::Error {
        rustls::Error::Other(OtherError(Arc::new(Self)))
    }
}

impl fmt::Display for SignerFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("--pkcs11-object: the token did not sign the handshake")
    }
}

impl std::error::Error for SignerFailed {}

#[cfg(test)]
mod tests;
