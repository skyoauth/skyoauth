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
//! 1. `--pkcs11-module`: the path must be absolute, refused before any file
//!    is touched otherwise; the file is checked (`super::credential`'s
//!    `check_module`: a regular file, not a symbolic link, owned by root or
//!    the effective user, not writable by its group or others), with no
//!    search of any path; a failure is exit 3.
//! 2. `--pkcs11-pin-file`: read as the key file is (`read_pin`), the PIN
//!    held in a `secrecy` string wiped on drop; a failure is exit 3, a PIN
//!    that is not one line exit 1.
//! 3. The module is loaded and initialized: it runs inside this process
//!    with its privileges. Every later refusal is exit 1, and from here
//!    on the module is finalized on every path, after its session (if
//!    any) is closed, once the key is dropped or a step refuses (unless the
//!    open or a signature was given up on: see "Deadline").
//! 4. `--pkcs11-token`: exactly one present token has the label.
//! 5. One read-only session, and one login as the user with the PIN, tried
//!    once: a refused PIN is never retried, since a retry could lock the
//!    token. The PIN is wiped once the open returns (the opening thread's
//!    hold on it ends with the login).
//! 6. `--pkcs11-object`: exactly one private key object and exactly one
//!    public key object have the label; both are Ed25519 (`CKK_EC_EDWARDS`
//!    on edwards25519) or both ECDSA P-256 (`CKK_EC` on `secp256r1`); the
//!    private one may sign (`CKA_SIGN`), and needs no login for each
//!    signature (`CKA_ALWAYS_AUTHENTICATE` absent or false: the PIN is
//!    gone once the open returns, so such a key could sign no handshake);
//!    when both have a `CKA_ID` that is
//!    not empty, the two are equal. The canonical `SubjectPublicKeyInfo`
//!    (tasks §13) is built from the public object's `CKA_EC_PARAMS` and
//!    `CKA_EC_POINT` (a token need not give `CKA_PUBLIC_KEY_INFO`), and
//!    must then match the first `--cert` certificate (`super::tls`,
//!    `ClientTls::with_pkcs11`).
//! 7. The two objects are one key pair: the private one signs a fixed test
//!    message, and the signature must verify with the public key (with
//!    `aws-lc-rs`). The label alone does not tie them together. This costs
//!    the token one signature more than the handshakes' (a token that asks
//!    for a touch, or counts its signatures, sees it).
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
//! # Deadline
//!
//! The module's calls are bounded by the command's deadline
//! (`--total-wait`, which starts before the credential is read): steps 3 to
//! 7 run on an opening thread, and each handshake's signature on a signing
//! thread, each waited for until the deadline at most (as `super::client`
//! resolves a name). A late open is [`CredentialError::TotalWait`], a late
//! signature [`SignerTimedOut`]: exit 6, nothing sent, and the late result
//! is forgotten, never dropped on the thread that made it. A call that never
//! returns is left in the module: the process ends with it there, unless the
//! call holds the dynamic loader's lock (a module whose load, or a `dlopen`
//! it makes itself, never returns), which the process's exit needs: the
//! refusal is printed, but the process does not end while that call lasts.
//! Once a wait has run out, by construction:
//!
//! - no module call starts (each call of the open is made only while the
//!   open is not given up on, and a given-up token signs nothing more); a
//!   call already started is left to end in the module;
//! - the session is never closed nor the module finalized or unloaded:
//!   `Started`'s drop calls nothing, whichever thread drops it last, so no
//!   finalize ever runs against the call in flight (before that, a call in
//!   flight holds the lock and a clone of the token, so the drop cannot run
//!   until it returns);
//! - the PIN is never touched by the thread left behind: a signing thread
//!   is never given it, and the opening thread holds only a shared handle
//!   to it, whose last holder ([`Pkcs11Key::open`]) then leaks it rather
//!   than wiping it as the process ends.
//!
//! One narrow race remains, which does not change the command's outcome: a
//! call that passed its `live` check just before the open was given up on
//! may start after the refusal is returned.
//!
//! Not bounded: the module file's check and the PIN file's read (steps 1
//! and 2, local files, as the key file's), and the close of the session
//! and the module's finalize when the key is dropped once the command is
//! done: a module that hangs in `C_Finalize` holds the command's end.
//!
//! # Redaction
//!
//! No error holds the PIN, a label, a path or a byte the token returned:
//! each is a `CredentialError` of a flag and a fixed problem, or
//! [`SignerFailed`] or [`SignerTimedOut`]. [`Pkcs11Key`] prints its type's
//! name only. The
//! `cryptoki` crate reports a few failures through the `log` facade; the
//! binary installs no logger, so nothing of them is written, and none of
//! them carries the PIN.

use std::{
    fmt, mem,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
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
    types::AuthPin,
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
/// (its private `Started`), unless a signature was given up on (see the
/// module's documentation, "Signing"). `Debug` prints the type's name only.
pub struct Pkcs11Key {
    token: Arc<Token>,
    kind: KeyKind,
    spki: Vec<u8>,
    /// When the signature of a handshake is given up on: the command's
    /// deadline (`--total-wait`), of the connection's key
    /// ([`Pkcs11Key::until`]); `None` for no deadline.
    end: Option<Instant>,
}

/// The module and session the whole process signs with, and the private
/// key object.
struct Token {
    started: Mutex<Started>,
    key: ObjectHandle,
    /// Set once the open or a signature was given up on, its call perhaps
    /// still in the module: `Started`'s, which its drop reads.
    abandoned: Arc<AtomicBool>,
}

/// The module's context once loaded, whether it was initialized, and its
/// one session once opened. Dropping it closes the session
/// (`C_CloseSession`, the session's own drop), then finalizes the module
/// (`C_Finalize`) once initialized: on every path once the module is
/// loaded, a refusal's included, unless the open or a signature was given
/// up on. `cryptoki`'s context has no drop of its own that finalizes: it is
/// a shared handle to the loaded library, unloaded when its last clone (the
/// session holds one) is dropped.
struct Started {
    session: Option<Session>,
    context: Pkcs11,
    initialized: bool,
    abandoned: Arc<AtomicBool>,
}

impl Drop for Started {
    fn drop(&mut self) {
        // The drop never runs against a call in flight, by construction:
        // - Until the key is built, every call is on the opening thread
        //   (`Pkcs11Key::open`'s), and the drop too.
        // - After, a call is made only on a signing thread
        //   (`TokenSigner::sign`) that holds, for the whole call, the
        //   lock's guard and a clone of the `Arc<Token>` this lives in: it
        //   cannot be dropped before the call returns.
        // - Once the open or a signature was given up on (`abandoned`), the
        //   process may be ending while the late call returns: the drop
        //   then calls nothing (no C_CloseSession, no C_Finalize, no
        //   unloading) and leaks the session and the context, which the
        //   process's exit reclaims. So it does even if the late call has
        //   returned, and whichever thread drops it last.
        tear_down(
            &self.abandoned,
            &mut self.session,
            self.initialized,
            &self.context,
            // A failure to finalize changes nothing the command did: it is
            // not reported.
            |context| {
                let _ = context.finalize();
            },
        );
    }
}

/// [`Started`]'s drop: closes the session, then finalizes the context of an
/// initialized module, reading `abandoned` before each, so that a wait which
/// runs out while the close is in the module starts no finalize after it.
/// An abandoned context is also kept by a leaked clone of its handle, so
/// that the module is not unloaded as the owner of `context` is dropped.
fn tear_down<S, C: Clone>(
    abandoned: &AtomicBool,
    session: &mut Option<S>,
    initialized: bool,
    context: &C,
    finalize: impl FnOnce(C),
) {
    let given_up = || abandoned.load(Ordering::SeqCst);
    if given_up() {
        mem::forget(session.take());
    } else {
        drop(session.take());
    }
    // `finalize` takes the context by value: a clone of the handle, the
    // module still loaded until the owner's own is dropped.
    if initialized && !given_up() {
        finalize(context.clone());
    }
    if given_up() {
        mem::forget(context.clone());
    }
}

/// What the opening thread is given: owned copies of the flags' values,
/// the PIN shared with [`Pkcs11Key::open`] (which alone wipes it), and the
/// mark of an open given up on.
struct Opening {
    module: PathBuf,
    token: String,
    object: String,
    pin: Arc<AuthPin>,
    abandoned: Arc<AtomicBool>,
}

/// `Ok` while the open is not given up on: each module call of the open is
/// made only after this, so that none starts once
/// [`Pkcs11Key::open`] has returned its refusal (a call already started
/// is left to end in the module).
fn live(abandoned: &AtomicBool) -> Result<(), CredentialError> {
    if abandoned.load(Ordering::SeqCst) {
        Err(open_timed_out())
    } else {
        Ok(())
    }
}

/// The refusal of an open that did not end within the deadline (exit 6).
const fn open_timed_out() -> CredentialError {
    CredentialError::TotalWait {
        flag: CredentialFlag::Pkcs11Module,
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
    /// `--pkcs11-pin-file` when its file is not as required (of
    /// `--pkcs11-module` too when its path is not absolute);
    /// [`CredentialError::TotalWait`] (exit 6) when the module had not
    /// opened the key by `end`; [`CredentialError::Refused`] (exit 1) of
    /// the flag whose step failed otherwise.
    pub fn open(
        module: &Path,
        token: &str,
        object: &str,
        pin_file: &Path,
        end: Option<Instant>,
    ) -> Result<Self, CredentialError> {
        credential::check_module(module)?;
        let pin = credential::read_pin(pin_file)?;
        time_left(end).ok_or_else(open_timed_out)?;
        // The opening thread holds a clone of the PIN until its login
        // returns; this one is the last dropped, so the PIN is wiped here,
        // never on that thread, and never once the open is given up on.
        let pin = Arc::new(pin);
        let abandoned = Arc::new(AtomicBool::new(false));
        let opening = Opening {
            module: module.to_path_buf(),
            token: token.to_owned(),
            object: object.to_owned(),
            pin: Arc::clone(&pin),
            abandoned: Arc::clone(&abandoned),
        };
        match within(end, move || Some(opening.open())) {
            Waited::Done(opened) => {
                drop(pin);
                opened.unwrap_or_else(|| {
                    Err(refused(
                        CredentialFlag::Pkcs11Module,
                        ContentProblem::ModuleFailed,
                    ))
                })
            }
            Waited::NotStarted => Err(refused(
                CredentialFlag::Pkcs11Module,
                ContentProblem::ModuleFailed,
            )),
            Waited::Late => {
                // The opening thread may be in a module call, with its
                // clone of the PIN: nothing more starts there, and what it
                // built is never closed, finalized or unloaded (`Started`'s
                // drop). The PIN is not wiped: its last clone is never
                // dropped, so no thread writes to it as the process ends.
                abandoned.store(true, Ordering::SeqCst);
                mem::forget(pin);
                Err(open_timed_out())
            }
        }
    }

    /// The key of one connection: this one, its handshake's signature given
    /// up on at `end` (the command's deadline; `None` for no deadline).
    pub(super) fn until(&self, end: Option<Instant>) -> Self {
        Self {
            token: Arc::clone(&self.token),
            kind: self.kind,
            spki: self.spki.clone(),
            end,
        }
    }

    /// The scheme the key signs with.
    const fn scheme(&self) -> SignatureScheme {
        match self.kind {
            KeyKind::Ed25519 => SignatureScheme::ED25519,
            KeyKind::EcdsaP256 => SignatureScheme::ECDSA_NISTP256_SHA256,
        }
    }
}

impl Opening {
    /// The open's steps from the module's load on, on the opening thread
    /// ([`Pkcs11Key::open`]), each module call made only while the open is
    /// not given up on ([`live`]).
    fn open(self) -> Result<Pkcs11Key, CredentialError> {
        let Self {
            module,
            token,
            object,
            pin,
            abandoned,
        } = self;
        let module_failed = |_| refused(CredentialFlag::Pkcs11Module, ContentProblem::ModuleFailed);
        live(&abandoned)?;
        let context = Pkcs11::new(module).map_err(|_| {
            refused(
                CredentialFlag::Pkcs11Module,
                ContentProblem::ModuleNotLoadable,
            )
        })?;
        // From here on, every return unloads the module (`Started`'s drop),
        // after closing the session once there is one and finalizing the
        // module once initialized; or, once the open is given up on, leaves
        // it all as it is.
        let mut started = Started {
            session: None,
            context,
            initialized: false,
            abandoned: Arc::clone(&abandoned),
        };
        live(&abandoned)?;
        started
            .context
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(module_failed)?;
        started.initialized = true;
        live(&abandoned)?;
        let mut found = Vec::new();
        for slot in started
            .context
            .get_slots_with_token()
            .map_err(module_failed)?
        {
            live(&abandoned)?;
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
        live(&abandoned)?;
        let session =
            started
                .session
                .insert(started.context.open_ro_session(slot).map_err(|_| {
                    refused(CredentialFlag::Pkcs11Token, ContentProblem::SessionRefused)
                })?);
        live(&abandoned)?;
        // Tried once, never again: a refused PIN could lock the token.
        let login = session.login(UserType::User, Some(&*pin));
        // This thread's clone only: `Pkcs11Key::open` wipes the PIN.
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
        let (key, kind, spki) = key_pair(session, &object, &abandoned)?;
        Ok(Pkcs11Key {
            token: Arc::new(Token {
                started: Mutex::new(started),
                key,
                abandoned,
            }),
            kind,
            spki,
            end: None,
        })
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
                end: self.end,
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
/// label (steps 6 and 7), each module call made only while the open is not
/// given up on (`abandoned`, [`live`]).
fn key_pair(
    session: &Session,
    label: &str,
    abandoned: &AtomicBool,
) -> Result<(ObjectHandle, KeyKind, Vec<u8>), CredentialError> {
    let flag = CredentialFlag::Pkcs11Object;
    let unreadable = |_| refused(flag, ContentProblem::ObjectUnreadable);
    let one = |class, missing, second| {
        live(abandoned)?;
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
    live(abandoned)?;
    let private_attributes = session
        .get_attributes(
            private,
            &[
                AttributeType::KeyType,
                AttributeType::EcParams,
                AttributeType::Sign,
                AttributeType::Id,
                AttributeType::AlwaysAuthenticate,
            ],
        )
        .map_err(unreadable)?;
    live(abandoned)?;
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
    // A key that needs the PIN again for each signature
    // (`CKA_ALWAYS_AUTHENTICATE`, a context-specific login before each
    // `C_Sign`) cannot sign here: the PIN is wiped once the open is done,
    // and each handshake signs without it.
    if always_authenticates(&private_attributes) {
        return Err(refused(flag, ContentProblem::AlwaysAuthenticate));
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
    // It costs the token one signature more than the handshakes'.
    live(abandoned)?;
    let probe = token_signature(session, private, public_kind, PROBE)
        .ok_or_else(|| refused(flag, ContentProblem::ProbeNotSigned))?;
    if !verifies(public_kind, &spki, PROBE, &probe) {
        return Err(refused(flag, ContentProblem::PairMismatch));
    }
    Ok((private, public_kind, spki))
}

/// Whether a private key object of `attributes` needs a login for each
/// signature (`CKA_ALWAYS_AUTHENTICATE` true); a token that does not give
/// the attribute has no such key.
fn always_authenticates(attributes: &[Attribute]) -> bool {
    attributes
        .iter()
        .any(|attribute| matches!(attribute, Attribute::AlwaysAuthenticate(true)))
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
/// one signature, given up on at `end`.
struct TokenSigner {
    token: Arc<Token>,
    kind: KeyKind,
    scheme: SignatureScheme,
    end: Option<Instant>,
}

impl fmt::Debug for TokenSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenSigner(..)")
    }
}

impl Signer for TokenSigner {
    /// The token's signature, made on a helper thread and waited for until
    /// `end` at most. A late one is given up on: the token is marked
    /// abandoned, so it signs nothing more and is never closed or finalized
    /// (`Started`'s drop), and the late result is forgotten.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        if self.token.abandoned.load(Ordering::SeqCst) {
            return Err(SignerFailed::error());
        }
        if time_left(self.end).is_none() {
            return Err(SignerTimedOut::error());
        }
        let token = Arc::clone(&self.token);
        let kind = self.kind;
        let message = message.to_vec();
        match within(self.end, move || token.signature(kind, &message)) {
            Waited::Done(signature) => signature.ok_or_else(SignerFailed::error),
            Waited::NotStarted => Err(SignerFailed::error()),
            Waited::Late => {
                // Set while this signer still holds its `Arc<Token>`: the
                // late thread's drop of its own clone is then never the
                // last before the flag is seen.
                self.token.abandoned.store(true, Ordering::SeqCst);
                Err(SignerTimedOut::error())
            }
        }
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

impl Token {
    /// The signature of `message` by the key, as TLS sends it, made on the
    /// signing thread with the lock held for the call; `None` when the
    /// token fails, or was abandoned (nothing more is asked of it then).
    /// The thread is handed no PIN: no signing thread ever holds it.
    fn signature(&self, kind: KeyKind, message: &[u8]) -> Option<Vec<u8>> {
        let started = self.started.lock().ok()?;
        if self.abandoned.load(Ordering::SeqCst) {
            return None;
        }
        started
            .session
            .as_ref()
            .and_then(|session| token_signature(session, self.key, kind, message))
    }
}

/// The time left until `end`, if any: without one, `Duration::MAX` (a wait
/// with no end).
fn time_left(end: Option<Instant>) -> Option<Duration> {
    match end {
        None => Some(Duration::MAX),
        Some(end) => end
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero()),
    }
}

/// What a call on a helper thread ([`within`]) came to.
#[derive(Debug, PartialEq, Eq)]
enum Waited<T> {
    /// It returned in time, with this; `None` too when it panicked.
    Done(Option<T>),
    /// Its result was not taken by the deadline: a call still running is
    /// left to end on its own, or with the process, and its result, or one
    /// taken too late, is forgotten.
    Late,
    /// No thread could be started: nothing was called.
    NotStarted,
}

/// `call` on a helper thread, waited for until `end` at most (without one,
/// with no limit), as `super::client` resolves a name. The closure, and so
/// all it holds, is dropped on that thread as the call returns, before its
/// result is sent: once `Done` is back, the thread holds nothing of the
/// caller's.
fn within<T, F>(end: Option<Instant>, call: F) -> Waited<T>
where
    T: Send + 'static,
    F: FnOnce() -> Option<T> + Send + 'static,
{
    // With no room in the channel, a result is handed over or the send fails:
    // none is ever left queued, to be dropped with the channel on this thread
    // after the wait ran out.
    let (sender, receiver) = mpsc::sync_channel(0);
    let spawned = thread::Builder::new()
        .name("pkcs11-call".to_owned())
        .spawn(move || {
            let done = call();
            // Nobody waits any more: a late result is left as it is, never
            // dropped here, so that a key opened too late is not closed or
            // finalized on this thread as the process ends (the caller may
            // not have marked it abandoned yet).
            if let Err(mpsc::SendError(late)) = sender.send(done) {
                mem::forget(late);
            }
        });
    if spawned.is_err() {
        return Waited::NotStarted;
    }
    handed_over(&receiver, || time_left(end))
}

/// The wait of [`within`] for the helper thread's result. `left` is the
/// time left, read after the thread was started and again once a result is
/// in: the caller may have been held up past the deadline while the thread
/// waited to hand it over, and such a result is late.
fn handed_over<T>(
    receiver: &mpsc::Receiver<Option<T>>,
    mut left: impl FnMut() -> Option<Duration>,
) -> Waited<T> {
    let Some(wait) = left() else {
        return Waited::Late;
    };
    // With `Duration::MAX`, `recv_timeout` waits with no end.
    match receiver.recv_timeout(wait) {
        Ok(done) if left().is_none() => {
            // As the thread does with a result it cannot hand over.
            mem::forget(done);
            Waited::Late
        }
        Ok(done) => Waited::Done(done),
        Err(mpsc::RecvTimeoutError::Timeout) => Waited::Late,
        Err(mpsc::RecvTimeoutError::Disconnected) => Waited::Done(None),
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

/// The token did not sign a handshake within the command's total wait
/// (`--total-wait`, `--pkcs11-object`): the signature was given up on, and
/// the token is used no more. A fixed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerTimedOut;

impl SignerTimedOut {
    /// The handshake's error of it.
    fn error() -> rustls::Error {
        rustls::Error::Other(OtherError(Arc::new(Self)))
    }
}

impl fmt::Display for SignerTimedOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("--pkcs11-object: the token did not sign the handshake within --total-wait")
    }
}

impl std::error::Error for SignerTimedOut {}

#[cfg(test)]
mod tests;
