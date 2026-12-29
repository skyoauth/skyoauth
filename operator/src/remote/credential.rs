//! The client credential's files, read before any connection
//! (`docs/proposals/operator-cli-remote.md`, "Client credential and key
//! loading"): the client key (`--key`), the client certificate chain
//! (`--cert`) and the CA that anchors the server's chain (`--ca`). Unix
//! only: the first release is Linux only, and S9a writes no other
//! platform's `--key` branch (D6 of
//! `docs/proposals/linux-only-first-release.md`).
//!
//! # The files
//!
//! Each file is read as the operator binary reads its seed file (D1):
//!
//! - it must be a regular file, not a symbolic link: its path is checked
//!   with `symlink_metadata` before it is opened, so a link, a directory, a
//!   device or a named pipe is refused without being opened, and the
//!   opened file is checked again and must be the same file (device and
//!   inode) as the path checked;
//! - its size is checked on the path and on the opened file, then at most
//!   one byte more than its cap is read into a fixed buffer, so a file
//!   that grows while it is read is refused all the same;
//! - the key file (`--key`) must also be owned by the process's effective
//!   user (read as D1 reads it: the owner of a pipe the process creates)
//!   and of mode 0600 exactly (no other permission bit, no special bit),
//!   on the path and on the opened file.
//!
//! The PKCS#11 key source's two files (`--key-source pkcs11`,
//! `docs/proposals/operator-cli-pkcs11.md`) are checked here too:
//!
//! - the PIN file (`--pkcs11-pin-file`, [`read_pin`]) is read as the key
//!   file is, its owner and mode included, at most [`MAX_PIN_FILE_BYTES`];
//! - the module (`--pkcs11-module`, [`check_module`]) is not read, only
//!   checked before it is loaded: a regular file, not a symbolic link, the
//!   same file once opened, owned by root or the effective user, and not
//!   writable by its group or others. Its directories are not checked.
//!
//! A failure there is an I/O failure ([`CredentialError::Io`], exit 3).
//! The `--body` file of a trust source write ([`read_body`], S9b PR 1b-b)
//! is read here too, as a certificate file is, at most
//! [`MAX_BODY_BYTES`]; its syntax is `super::body`'s to check. So is the
//! `--body` file of a keyset version's create ([`read_keyset_body`], S9b
//! PR 2b), at most [`MAX_KEYSET_BODY_BYTES`]. So is the `--public-key` file
//! of an enrollment or a credential add ([`read_public_key`], S9b PR 5d),
//! at most [`MAX_PUBLIC_KEY_FILE_BYTES`]: an operator's public key, DER or
//! one `PUBLIC KEY` PEM section, refused with a fixed text (exit 3) when
//! it is anything else ([`PublicKeyProblem`]), a private key included.
//! No access control list is read (the standard library cannot); Linux
//! shows a POSIX ACL's grants in the group bits, so a key file an ACL lets
//! others read is not of mode 0600.
//!
//! # The contents
//!
//! - `--key` ([`ClientKey`], at most [`MAX_KEY_FILE_BYTES`]): exactly one
//!   PEM section, `-----BEGIN PRIVATE KEY-----` (PKCS#8), and no other
//!   text; the `-----BEGIN ` lines are counted on every line first, so a
//!   second section is refused as such; an `RSA PRIVATE KEY`,
//!   `EC PRIVATE KEY` or `ENCRYPTED PRIVATE KEY` section is refused; its
//!   DER must be an Ed25519 or ECDSA P-256 key ([`KeyKind`]): P-384, P-521,
//!   RSA, ML-DSA and every other kind are refused by the key's own
//!   algorithm identifier and curve.
//! - `--cert` and `--ca` ([`CertificateChain`], at most
//!   [`MAX_CERTIFICATE_FILE_BYTES`]): one to [`MAX_CERTIFICATES`]
//!   `CERTIFICATE` sections and no other text, each one whole DER
//!   `SEQUENCE` (the certificate's content is the TLS client's to check).
//!
//! A refused content is [`CredentialError::Refused`], exit 1. The TLS
//! client's configuration (`super::tls`, `ClientTls::new`) then loads the
//! key with its provider, compares its public key byte for byte with the
//! two canonical forms and checks that it matches the certificate (steps 4
//! and 5), before any connection; each refusal there is also `Refused`.
//!
//! # Redaction
//!
//! No error holds a path, a byte of a file or any key material: an error
//! names its flag and the kind of its failure, with the I/O error's kind at
//! most. [`ClientKey`] and [`CertificateChain`] print their type's name
//! only, and implement no `Display`, `Clone` or comparison.
//!
//! # Wiping
//!
//! The key file's bytes are read into a fixed array wiped on drop
//! (`Zeroizing`), with no buffer in between, and decoded straight into a
//! second one, the key's DER, held on the heap by the [`ClientKey`] so that
//! moving the key moves a pointer, not the bytes, and wiped when the key is
//! dropped or wiped by hand ([`zeroize::Zeroize`]); both are wiped on every
//! return, refusals and errors included. Both array types are checked at
//! compile time to be wiped on drop; the key's own drop calls the same
//! in-place wipe the tests check on a live key (what the compiler does not
//! check is that the heap array is the one wiped, which the tests do). A
//! certificate file is read into a heap buffer wiped on drop, allocated
//! once at its cap plus one byte, and its sections are decoded one at a
//! time into a second one, wiped on drop too, on every return: a key file
//! given as `--cert` or `--ca` is read and decoded there before it is
//! refused. Not covered (the residuals of the
//! proposal): the copies the system keeps (the page cache of the file,
//! swap, a core dump, a hibernation image), registers and stack
//! temporaries of the decoding, a process killed before the wipes run, and
//! the copies the TLS client's provider makes of the key it loads (their
//! wipe is the provider's, not verified here).
//! The key never comes from the command line, the environment or standard
//! input.
//!
//! The PIN file's bytes are read into a fixed array wiped on drop, and the
//! PIN is copied once, straight into the `secrecy` string the token's
//! login takes ([`AuthPin`], wiped on drop); no error, `Debug` or message
//! holds a byte of it. Not covered: the copies the module makes of it.

use std::{
    fmt,
    fs::{self, File, Metadata},
    io::{self, Read as _},
    path::Path,
};

use cryptoki::types::AuthPin;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{
    body::{MAX_BODY_BYTES, MAX_KEYSET_BODY_BYTES},
    der::{self, KeyKind, KeyRefusal},
    pem::{self, PemError},
};
use crate::identity::public_identity_of_spki;

/// The largest key file, in bytes (a pick of the proposal: an Ed25519
/// key's PEM is about 120 bytes, a P-256 key's about 240).
pub const MAX_KEY_FILE_BYTES: usize = 4096;

/// The largest certificate file (`--cert`, `--ca`), in bytes.
pub const MAX_CERTIFICATE_FILE_BYTES: usize = 64 * 1024;

/// The most certificates a certificate file holds.
pub const MAX_CERTIFICATES: usize = 8;

/// The largest `--public-key` file, in bytes (S9b PR 5d): far above the
/// PEM of the largest key the service takes (4096 bytes of DER).
pub const MAX_PUBLIC_KEY_FILE_BYTES: usize = 64 * 1024;

/// The largest DER a key file can decode to: three bytes per four symbols.
const MAX_KEY_DER_BYTES: usize = MAX_KEY_FILE_BYTES / 4 * 3;

/// The required mode of the key file: read and write for its owner,
/// nothing else, no special bit.
const KEY_FILE_MODE: u32 = 0o600;

/// The largest PIN file (`--pkcs11-pin-file`), in bytes: one line, its
/// newline included.
pub const MAX_PIN_FILE_BYTES: usize = 256;

/// The PIN file's bytes, at most one more than [`MAX_PIN_FILE_BYTES`]:
/// wiped on drop.
type PinFileBuffer = Zeroizing<[u8; MAX_PIN_FILE_BYTES + 1]>;

/// The UID of root, which may own the PKCS#11 module.
const ROOT_UID: u32 = 0;

/// The mode bits that let the module's group or others write it.
const GROUP_OTHER_WRITE: u32 = 0o022;

/// The key file's bytes, at most one more than [`MAX_KEY_FILE_BYTES`]:
/// wiped on drop.
type KeyFileBuffer = Zeroizing<[u8; MAX_KEY_FILE_BYTES + 1]>;

/// The key's DER: wiped on drop.
type KeyDer = Zeroizing<[u8; MAX_KEY_DER_BYTES]>;

/// A certificate file's bytes, and the DER of one of its sections while it
/// is checked: on the heap (each up to 64 KiB, too large for the stack),
/// allocated once at its full length and never grown, so never moved, and
/// wiped on drop, its whole allocation included.
type CertificateBuffer = Zeroizing<Vec<u8>>;

/// Compiles only for a type that is wiped on drop.
const fn assert_wiped_on_drop<T: ZeroizeOnDrop>() {}

// The buffers that hold the key, and the certificate files' buffers (a key
// file given as `--cert` or `--ca` is read there), are wiped on drop, or
// the crate does not build.
const _: () = {
    assert_wiped_on_drop::<KeyFileBuffer>();
    assert_wiped_on_drop::<KeyDer>();
    assert_wiped_on_drop::<CertificateBuffer>();
    assert_wiped_on_drop::<PinFileBuffer>();
    assert_wiped_on_drop::<AuthPin>();
};

/// A [`CertificateBuffer`] of `length` zero bytes.
fn certificate_buffer(length: usize) -> CertificateBuffer {
    Zeroizing::new(vec![0_u8; length])
}

/// The flag that names a credential file, in every message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialFlag {
    /// `--ca`.
    Ca,
    /// `--cert`.
    Cert,
    /// `--key`.
    Key,
    /// `--body` (`remote trust-sources create` and `update`): no
    /// credential, but read as the certificate files are ([`read_body`]).
    Body,
    /// `--body` of `remote keyset-versions create`, read as [`Self::Body`]
    /// is, to its own cap ([`read_keyset_body`]).
    KeysetBody,
    /// `--public-key` of `remote operators enroll` and `remote credentials
    /// add`: no credential of the client's, read as [`Self::Body`] is
    /// ([`read_public_key`]).
    PublicKey,
    /// `--pkcs11-module`: the PKCS#11 module, checked (`check_module`)
    /// and loaded, never read here.
    Pkcs11Module,
    /// `--pkcs11-token`: the token's label (no file).
    Pkcs11Token,
    /// `--pkcs11-object`: the key objects' label (no file).
    Pkcs11Object,
    /// `--pkcs11-pin-file`: the user PIN's file (`read_pin`).
    Pkcs11PinFile,
}

impl CredentialFlag {
    /// The flag, as given on the command line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ca => "--ca",
            Self::Cert => "--cert",
            Self::Key => "--key",
            Self::Body | Self::KeysetBody => "--body",
            Self::PublicKey => "--public-key",
            Self::Pkcs11Module => "--pkcs11-module",
            Self::Pkcs11Token => "--pkcs11-token",
            Self::Pkcs11Object => "--pkcs11-object",
            Self::Pkcs11PinFile => "--pkcs11-pin-file",
        }
    }

    /// The largest file the flag takes, in bytes (0 for a flag whose file
    /// is not read, or that names none).
    const fn cap(self) -> usize {
        match self {
            Self::Ca | Self::Cert => MAX_CERTIFICATE_FILE_BYTES,
            Self::Key => MAX_KEY_FILE_BYTES,
            Self::Body => MAX_BODY_BYTES,
            Self::KeysetBody => MAX_KEYSET_BODY_BYTES,
            Self::PublicKey => MAX_PUBLIC_KEY_FILE_BYTES,
            Self::Pkcs11PinFile => MAX_PIN_FILE_BYTES,
            Self::Pkcs11Module | Self::Pkcs11Token | Self::Pkcs11Object => 0,
        }
    }
}

/// The bytes of the `--body` file at `path`, read as a certificate file
/// is (a regular file, not a symbolic link, the same file once opened, at
/// most [`MAX_BODY_BYTES`], one byte more read to tell), its owner and mode
/// unchecked: it holds no secret. Its syntax is checked when the write is
/// made of it.
///
/// # Errors
///
/// [`CredentialError::Io`] (exit 3) when the file cannot be read, is a
/// symbolic link or not a regular file, changed between its check and its
/// opening, or is larger than [`MAX_BODY_BYTES`].
pub fn read_body(path: &Path) -> Result<Vec<u8>, CredentialError> {
    read_body_of(path, CredentialFlag::Body)
}

/// The bytes of the `--body` file at `path` of a keyset version's create,
/// read as [`read_body`] reads, at most [`MAX_KEYSET_BODY_BYTES`].
///
/// # Errors
///
/// As [`read_body`]'s, its cap [`MAX_KEYSET_BODY_BYTES`].
pub fn read_keyset_body(path: &Path) -> Result<Vec<u8>, CredentialError> {
    read_body_of(path, CredentialFlag::KeysetBody)
}

/// A `--body` file of `flag`, at most its cap.
fn read_body_of(path: &Path, flag: CredentialFlag) -> Result<Vec<u8>, CredentialError> {
    let mut buffer = vec![0_u8; flag.cap() + 1];
    let length = read_file(path, flag, false, &mut buffer)?;
    buffer.truncate(length);
    Ok(buffer)
}

/// The operator public key of the `--public-key` file at `path` (S9b PR
/// 5d), read as [`read_body`] reads (its owner and mode unchecked: it holds
/// no secret), at most [`MAX_PUBLIC_KEY_FILE_BYTES`]; then its contents:
/// DER, or exactly one `PUBLIC KEY` PEM section and no other text, decoded;
/// either way one parse of the DER (`der::is_spki`), and the public
/// identity the service derives from it ([`public_identity_of_spki`]). The
/// DER's length is not bounded here but by the file's cap: the service's
/// bound (4096 bytes, `MAX_SPKI_DER_BYTES`) is its own check, answered 400
/// `invalid_request` after authorization and the acknowledgement's gate.
///
/// # Errors
///
/// [`CredentialError::Io`] (exit 3) as [`read_body`]'s, its cap
/// [`MAX_PUBLIC_KEY_FILE_BYTES`], and with [`FileProblem::NotPublicKey`]
/// when the contents are not such a key ([`PublicKeyProblem`]).
pub fn read_public_key(path: &Path) -> Result<PublicKey, CredentialError> {
    let flag = CredentialFlag::PublicKey;
    let text = read_body_of(path, flag)?;
    let failure = |problem| CredentialError::Io {
        flag,
        problem: FileProblem::NotPublicKey(problem),
    };
    let der = decode_public_key(&text).map_err(failure)?;
    // `None` only for a DER over the service's bound: no answer of it can
    // be applied or pending.
    let public_identity = public_identity_of_spki(&der).ok();
    Ok(PublicKey {
        der,
        public_identity,
    })
}

/// The DER of a `--public-key` file's `text`: the text itself without a
/// `-----BEGIN ` line, else its one PEM section's, which must be `PUBLIC
/// KEY`; then the outline of a `SubjectPublicKeyInfo`.
fn decode_public_key(text: &[u8]) -> Result<Vec<u8>, PublicKeyProblem> {
    if text.is_empty() {
        return Err(PublicKeyProblem::Empty);
    }
    let der = match pem::begin_lines(text) {
        0 => text.to_vec(),
        1 => {
            let sections = pem::sections(text).map_err(|_| PublicKeyProblem::Framing)?;
            let [section] = sections.as_slice() else {
                return Err(PublicKeyProblem::Framing);
            };
            match section.label {
                b"PUBLIC KEY" => {}
                label if label.ends_with(b"PRIVATE KEY") => {
                    return Err(PublicKeyProblem::PrivateKey);
                }
                _ => return Err(PublicKeyProblem::OtherSection),
            }
            let mut der = vec![0_u8; text.len()];
            let length =
                pem::decode(section.body, &mut der).map_err(|_| PublicKeyProblem::Base64)?;
            der.truncate(length);
            der
        }
        _ => return Err(PublicKeyProblem::SecondSection),
    };
    if der::is_spki(&der) {
        Ok(der)
    } else {
        Err(PublicKeyProblem::NotSpki)
    }
}

/// An operator's public key, from a `--public-key` file: its DER
/// `SubjectPublicKeyInfo` outline, and the public identity the service
/// derives from it. Public material, but `Debug` prints the type's name
/// only.
pub struct PublicKey {
    der: Vec<u8>,
    public_identity: Option<String>,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKey(..)")
    }
}

impl PublicKey {
    /// The key's DER.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The key's canonical public identity, `spki-sha256:` and 64
    /// lowercase hexadecimal digits; `None` for a DER over the service's
    /// 4096 bytes, which it refuses (400) before it writes or queues
    /// anything.
    #[must_use]
    pub fn public_identity(&self) -> Option<&str> {
        self.public_identity.as_deref()
    }

    /// The key of `der`, its outline unchecked: the unit tests' own.
    #[cfg(test)]
    pub(crate) fn of_der(der: &[u8]) -> Self {
        Self {
            der: der.to_vec(),
            public_identity: public_identity_of_spki(der).ok(),
        }
    }
}

/// Why a `--public-key` file's contents are not an operator's public key
/// (exit 3). Every text is fixed: no byte of the file is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublicKeyProblem {
    /// The file is empty.
    Empty,
    /// A PEM section of a private key (`PRIVATE KEY`, `RSA PRIVATE KEY`,
    /// `EC PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`, ...): never sent.
    PrivateKey,
    /// More than one `-----BEGIN ` line.
    SecondSection,
    /// Text outside the PEM section (before or after it), an empty line,
    /// or a section not closed by its own `END` line.
    Framing,
    /// A section of another label than `PUBLIC KEY`.
    OtherSection,
    /// The section's body is not canonical padded base64.
    Base64,
    /// The DER is not one `SubjectPublicKeyInfo` outline and nothing else
    /// (`der::is_spki`): a private key's DER among others.
    NotSpki,
}

impl PublicKeyProblem {
    /// The problem's fixed text.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "the file is empty",
            Self::PrivateKey => "a private key's PEM section: only a public key is ever sent",
            Self::SecondSection => "more than one PEM section: the file holds one PUBLIC KEY",
            Self::Framing => "text outside the PEM section, or a section that is not well formed",
            Self::OtherSection => "a section other than PUBLIC KEY",
            Self::Base64 => "the PEM section's body is not valid base64",
            Self::NotSpki => "not a DER SubjectPublicKeyInfo (nor one PUBLIC KEY PEM section)",
        }
    }
}

/// Why a file could not be read as the flag requires (exit 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileProblem {
    /// The file cannot be read (missing, unreadable), of this kind.
    Unreadable(io::ErrorKind),
    /// The process's effective user cannot be read, of this kind.
    OwnerUnknown(io::ErrorKind),
    /// A symbolic link, not the file itself.
    SymbolicLink,
    /// Not a regular file.
    NotRegularFile,
    /// Not owned by the effective user (the key file, the PIN file).
    NotOwned,
    /// Of another mode than 0600 (the key file, the PIN file).
    Mode,
    /// Owned by neither root nor the effective user (the PKCS#11 module).
    ModuleOwner,
    /// Writable by its group or others (the PKCS#11 module).
    Writable,
    /// Not the same file once opened as the path checked.
    Changed,
    /// Larger than the flag's cap.
    TooLarge,
    /// Not an operator's public key (`--public-key`).
    NotPublicKey(PublicKeyProblem),
    /// Not an absolute path (the PKCS#11 module, never searched for).
    NotAbsolute,
}

/// Why a file's contents are refused (exit 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContentProblem {
    /// Text outside the PEM section(s), an empty line, or a section not
    /// closed by its own `END` line.
    Framing,
    /// No PEM section.
    NoSection,
    /// More than one PEM section in the key file.
    SecondSection,
    /// An `RSA PRIVATE KEY` (PKCS#1) section.
    RsaPrivateKey,
    /// An `EC PRIVATE KEY` (SEC 1) section.
    EcPrivateKey,
    /// An `ENCRYPTED PRIVATE KEY` section.
    EncryptedPrivateKey,
    /// A section of another label than the file takes.
    OtherSection,
    /// More than [`MAX_CERTIFICATES`] certificates.
    TooManyCertificates,
    /// A section's body is not canonical padded base64.
    Base64,
    /// The key is not PKCS#8 DER of the form its algorithm says.
    NotPkcs8,
    /// The key is of another kind than Ed25519 or ECDSA P-256.
    KeyKind,
    /// A certificate's DER is not one whole `SEQUENCE`.
    NotCertificate,
    /// The TLS provider cannot load the key (key loading step 4).
    KeyNotLoadable,
    /// The key's public key, as the TLS provider derives it, is not one of
    /// the two canonical forms (step 4).
    PublicKeyForm,
    /// The key is not the key of the first `--cert` certificate (step 5).
    KeyMismatch,
    /// The first `--cert` certificate cannot be read as an X.509
    /// certificate (step 5 reads its public key).
    CertificateUnreadable,
    /// A `--ca` certificate cannot be a trust anchor.
    NotTrustAnchor,
    /// The PIN file holds no PIN (`--pkcs11-pin-file`).
    PinEmpty,
    /// The PIN file is not one line of UTF-8 text with no control
    /// character but one final newline (`--pkcs11-pin-file`).
    PinForm,
    /// The file cannot be loaded as a PKCS#11 module (`--pkcs11-module`).
    ModuleNotLoadable,
    /// The module did not start, or did not list its tokens
    /// (`--pkcs11-module`).
    ModuleFailed,
    /// No present token has the label (`--pkcs11-token`).
    TokenNotFound,
    /// More than one present token has the label (`--pkcs11-token`).
    TokenNotUnique,
    /// The token refused a session (`--pkcs11-token`).
    SessionRefused,
    /// The token refused the PIN, tried once (`--pkcs11-pin-file`).
    PinIncorrect,
    /// The token's user PIN is locked (`--pkcs11-pin-file`).
    PinLocked,
    /// The token refused the login otherwise (`--pkcs11-pin-file`).
    LoginRefused,
    /// No private key object has the label (`--pkcs11-object`).
    PrivateKeyNotFound,
    /// More than one private key object has the label (`--pkcs11-object`).
    PrivateKeyNotUnique,
    /// No public key object has the label (`--pkcs11-object`).
    PublicKeyNotFound,
    /// More than one public key object has the label (`--pkcs11-object`).
    PublicKeyNotUnique,
    /// The token did not give a key object's attributes
    /// (`--pkcs11-object`).
    ObjectUnreadable,
    /// The key objects are not an Ed25519 or ECDSA P-256 pair of one kind
    /// (`--pkcs11-object`).
    ObjectKind,
    /// The private key object may not sign (`--pkcs11-object`).
    NotForSigning,
    /// The private key object needs a login for each signature
    /// (`CKA_ALWAYS_AUTHENTICATE`), which the client never gives
    /// (`--pkcs11-object`).
    AlwaysAuthenticate,
    /// The private and public key objects both have a `CKA_ID`, and the two
    /// differ (`--pkcs11-object`).
    ObjectIdMismatch,
    /// The token did not sign the probe with the private key object
    /// (`--pkcs11-object`).
    ProbeNotSigned,
    /// The probe's signature by the private key object does not verify
    /// with the public key object's key: the two are not one key pair
    /// (`--pkcs11-object`).
    PairMismatch,
}

/// Why a credential file is refused, named by its flag. Carries no path,
/// no byte of the file and no key material. Its variants are its exit
/// codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialError {
    /// The file could not be read as required: exit 3.
    Io {
        /// The file's flag.
        flag: CredentialFlag,
        /// What is wrong with the file.
        problem: FileProblem,
    },
    /// The file's contents are refused: exit 1.
    Refused {
        /// The file's flag.
        flag: CredentialFlag,
        /// What is wrong with the contents.
        problem: ContentProblem,
    },
    /// The PKCS#11 module had not opened the key when `--total-wait` ran
    /// out (`super::pkcs11`): nothing was sent, exit 6.
    TotalWait {
        /// The module's flag.
        flag: CredentialFlag,
    },
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Io { flag, problem } => {
                f.write_str(flag.as_str())?;
                f.write_str(": ")?;
                match problem {
                    FileProblem::Unreadable(kind) => {
                        write!(f, "the file cannot be read ({kind})")
                    }
                    FileProblem::OwnerUnknown(kind) => {
                        write!(f, "the effective user cannot be read ({kind})")
                    }
                    FileProblem::SymbolicLink => {
                        f.write_str("a symbolic link, not the file itself")
                    }
                    FileProblem::NotRegularFile => f.write_str("not a regular file"),
                    FileProblem::NotOwned => {
                        f.write_str("the file is not owned by the effective user")
                    }
                    FileProblem::Mode => f.write_str("the file's mode is not exactly 0600"),
                    FileProblem::ModuleOwner => {
                        f.write_str("the file is owned by neither root nor the effective user")
                    }
                    FileProblem::Writable => {
                        f.write_str("the file can be written by its group or others")
                    }
                    FileProblem::Changed => {
                        f.write_str("the file changed between its check and its opening")
                    }
                    FileProblem::TooLarge => {
                        write!(f, "the file is larger than {} bytes", flag.cap())
                    }
                    FileProblem::NotPublicKey(problem) => f.write_str(problem.as_str()),
                    FileProblem::NotAbsolute => {
                        f.write_str("the path is not absolute: the module is never searched for")
                    }
                }
            }
            Self::TotalWait { flag } => {
                f.write_str(flag.as_str())?;
                f.write_str(": the module had not opened the key when --total-wait ran out")
            }
            Self::Refused { flag, problem } => {
                f.write_str(flag.as_str())?;
                f.write_str(": ")?;
                f.write_str(match problem {
                    ContentProblem::Framing => {
                        "text outside the PEM section, or a section that is not well formed"
                    }
                    ContentProblem::NoSection => "no PEM section",
                    ContentProblem::SecondSection => {
                        "more than one PEM section: the key file holds one PRIVATE KEY section"
                    }
                    ContentProblem::RsaPrivateKey => {
                        "an RSA PRIVATE KEY section: only PKCS#8 (BEGIN PRIVATE KEY) is taken"
                    }
                    ContentProblem::EcPrivateKey => {
                        "an EC PRIVATE KEY section: only PKCS#8 (BEGIN PRIVATE KEY) is taken"
                    }
                    ContentProblem::EncryptedPrivateKey => {
                        "an ENCRYPTED PRIVATE KEY section: only an unencrypted PKCS#8 key \
                         (BEGIN PRIVATE KEY) is taken"
                    }
                    ContentProblem::OtherSection => match flag {
                        CredentialFlag::Key => {
                            "a section other than PRIVATE KEY: only PKCS#8 is taken"
                        }
                        CredentialFlag::Ca
                        | CredentialFlag::Cert
                        | CredentialFlag::Body
                        | CredentialFlag::KeysetBody
                        | CredentialFlag::PublicKey
                        | CredentialFlag::Pkcs11Module
                        | CredentialFlag::Pkcs11Token
                        | CredentialFlag::Pkcs11Object
                        | CredentialFlag::Pkcs11PinFile => "a section other than CERTIFICATE",
                    },
                    ContentProblem::TooManyCertificates => "more than 8 certificates in the file",
                    ContentProblem::Base64 => "a PEM section's body is not valid base64",
                    ContentProblem::NotPkcs8 => "the PRIVATE KEY section is not a PKCS#8 key",
                    ContentProblem::KeyKind => {
                        "the key is not Ed25519 or ECDSA P-256 (every other kind, P-384, P-521, \
                         RSA and ML-DSA included, is refused)"
                    }
                    ContentProblem::NotCertificate => {
                        "a CERTIFICATE section is not one DER certificate"
                    }
                    ContentProblem::KeyNotLoadable => "the TLS provider cannot load the key",
                    ContentProblem::PublicKeyForm => {
                        "the key's public key is not of the canonical Ed25519 or P-256 form"
                    }
                    ContentProblem::KeyMismatch => {
                        "the key is not the key of the first --cert certificate"
                    }
                    ContentProblem::CertificateUnreadable => {
                        "the first certificate is not an X.509 certificate the TLS client can read"
                    }
                    ContentProblem::NotTrustAnchor => {
                        "a certificate cannot be used as a trust anchor"
                    }
                    ContentProblem::PinEmpty => "the file holds no PIN",
                    ContentProblem::PinForm => {
                        "the file is not one line of UTF-8 text: at most one final newline and \
                         no other control character"
                    }
                    ContentProblem::ModuleNotLoadable => {
                        "the file cannot be loaded as a PKCS#11 module"
                    }
                    ContentProblem::ModuleFailed => {
                        "the PKCS#11 module did not start or did not list its tokens"
                    }
                    ContentProblem::TokenNotFound => "no present token has this label",
                    ContentProblem::TokenNotUnique => "more than one present token has this label",
                    ContentProblem::SessionRefused => "the token refused a session",
                    ContentProblem::PinIncorrect => {
                        "the token refused the PIN (tried once and not again, so as not to lock \
                         the token)"
                    }
                    ContentProblem::PinLocked => "the token's user PIN is locked",
                    ContentProblem::LoginRefused => "the token refused the login",
                    ContentProblem::PrivateKeyNotFound => "no private key object has this label",
                    ContentProblem::PrivateKeyNotUnique => {
                        "more than one private key object has this label"
                    }
                    ContentProblem::PublicKeyNotFound => "no public key object has this label",
                    ContentProblem::PublicKeyNotUnique => {
                        "more than one public key object has this label"
                    }
                    ContentProblem::ObjectUnreadable => {
                        "the token did not give the key objects' attributes"
                    }
                    ContentProblem::ObjectKind => {
                        "the key objects are not an Ed25519 or ECDSA P-256 key pair of one kind"
                    }
                    ContentProblem::NotForSigning => "the private key object may not sign",
                    ContentProblem::AlwaysAuthenticate => {
                        "the private key object needs the PIN again for each signature \
                         (CKA_ALWAYS_AUTHENTICATE), which the client never gives: it logs in \
                         once and wipes the PIN"
                    }
                    ContentProblem::ObjectIdMismatch => {
                        "the private and public key objects have different IDs (CKA_ID)"
                    }
                    ContentProblem::ProbeNotSigned => {
                        "the token did not sign a test message with the private key object"
                    }
                    ContentProblem::PairMismatch => {
                        "the private and public key objects are not one key pair: a test \
                         signature does not verify"
                    }
                })
            }
        }
    }
}

impl std::error::Error for CredentialError {}

/// The client key of `--key`: its PKCS#8 DER, held on the heap in an array
/// wiped on drop, and its kind. `Debug` prints the type's name only.
pub struct ClientKey {
    der: Box<KeyDer>,
    length: usize,
    kind: KeyKind,
}

impl fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientKey(..)")
    }
}

impl Zeroize for ClientKey {
    /// Wipes the key's DER, in place, and empties the key.
    fn zeroize(&mut self) {
        Zeroize::zeroize(&mut *self.der);
        self.length = 0;
    }
}

// Dropping the key runs the same in-place wipe the tests check on a live key.
impl Drop for ClientKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ClientKey {
    /// Reads and checks the client key file at `path` (`--key`).
    ///
    /// # Errors
    ///
    /// [`CredentialError::Io`] when the file cannot be read, is a symbolic
    /// link or not a regular file, is not owned by the effective user or
    /// not of mode 0600, changed between its check and its opening, or is
    /// larger than [`MAX_KEY_FILE_BYTES`]; [`CredentialError::Refused`]
    /// when it is not one PKCS#8 PEM section and nothing else, or its key
    /// is not Ed25519 or ECDSA P-256.
    pub fn load(path: &Path) -> Result<Self, CredentialError> {
        let flag = CredentialFlag::Key;
        let mut buffer = KeyFileBuffer::new([0_u8; MAX_KEY_FILE_BYTES + 1]);
        let length = read_file(path, flag, true, &mut buffer[..])?;
        let mut der = Box::new(KeyDer::new([0_u8; MAX_KEY_DER_BYTES]));
        let (length, kind) = decode_key(&buffer[..length], &mut der[..])
            .map_err(|problem| CredentialError::Refused { flag, problem })?;
        Ok(Self { der, length, kind })
    }

    /// The key's kind.
    #[must_use]
    pub const fn kind(&self) -> KeyKind {
        self.kind
    }

    /// The key's PKCS#8 DER, borrowed from the key's own buffer: the TLS
    /// client lends it to its provider and makes no copy of its own.
    pub(crate) fn der(&self) -> &[u8] {
        &self.der[..self.length]
    }
}

/// Decodes the key file's text into `der`: the DER's length and the key's
/// kind. `der` may hold part of the key on a refusal, wiped by its owner.
fn decode_key(text: &[u8], der: &mut [u8]) -> Result<(usize, KeyKind), ContentProblem> {
    if pem::begin_lines(text) > 1 {
        return Err(ContentProblem::SecondSection);
    }
    let sections = pem::sections(text).map_err(content_problem)?;
    let [section] = sections.as_slice() else {
        return Err(ContentProblem::NoSection);
    };
    match section.label {
        b"PRIVATE KEY" => {}
        b"RSA PRIVATE KEY" => return Err(ContentProblem::RsaPrivateKey),
        b"EC PRIVATE KEY" => return Err(ContentProblem::EcPrivateKey),
        b"ENCRYPTED PRIVATE KEY" => return Err(ContentProblem::EncryptedPrivateKey),
        _ => return Err(ContentProblem::OtherSection),
    }
    let length = pem::decode(section.body, der).map_err(content_problem)?;
    let kind = der::pkcs8_kind(&der[..length]).map_err(|refusal| match refusal {
        KeyRefusal::Malformed => ContentProblem::NotPkcs8,
        KeyRefusal::Kind => ContentProblem::KeyKind,
    })?;
    Ok((length, kind))
}

const fn content_problem(error: PemError) -> ContentProblem {
    match error {
        PemError::Framing => ContentProblem::Framing,
        PemError::Base64 => ContentProblem::Base64,
    }
}

/// The certificates of `--cert` (the client's chain, its end-entity
/// certificate first) or of `--ca` (the trust anchor of the server's
/// chain), as DER. Public material, but `Debug` prints the type's name
/// only all the same, as for every type that holds a certificate.
pub struct CertificateChain {
    certificates: Vec<Vec<u8>>,
}

impl fmt::Debug for CertificateChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CertificateChain(..)")
    }
}

impl CertificateChain {
    /// Reads and checks the certificate file at `path`, of `flag`
    /// (`--cert` or `--ca`; `--key` is never a certificate file).
    ///
    /// # Errors
    ///
    /// [`CredentialError::Io`] when the file cannot be read, is a symbolic
    /// link or not a regular file, changed between its check and its
    /// opening, or is larger than [`MAX_CERTIFICATE_FILE_BYTES`];
    /// [`CredentialError::Refused`] when it is not one to
    /// [`MAX_CERTIFICATES`] `CERTIFICATE` sections and nothing else, each
    /// one DER `SEQUENCE`, or when `flag` is `--key` or `--body`.
    pub fn load(path: &Path, flag: CredentialFlag) -> Result<Self, CredentialError> {
        if matches!(
            flag,
            CredentialFlag::Key
                | CredentialFlag::Body
                | CredentialFlag::KeysetBody
                | CredentialFlag::PublicKey
                | CredentialFlag::Pkcs11Module
                | CredentialFlag::Pkcs11Token
                | CredentialFlag::Pkcs11Object
                | CredentialFlag::Pkcs11PinFile
        ) {
            return Err(CredentialError::Refused {
                flag,
                problem: ContentProblem::OtherSection,
            });
        }
        // Wiped on every return: a key file given as `--cert` is read here too.
        let mut buffer = certificate_buffer(MAX_CERTIFICATE_FILE_BYTES + 1);
        let length = read_file(path, flag, false, &mut buffer[..])?;
        let certificates = decode_certificates(&buffer[..length])
            .map_err(|problem| CredentialError::Refused { flag, problem })?;
        Ok(Self { certificates })
    }

    /// How many certificates the file holds: 1 to [`MAX_CERTIFICATES`].
    #[must_use]
    pub fn count(&self) -> usize {
        self.certificates.len()
    }

    /// The certificates' DER, in the file's order.
    pub fn certificates(&self) -> impl Iterator<Item = &[u8]> {
        self.certificates.iter().map(Vec::as_slice)
    }
}

/// The DER of each `CERTIFICATE` section of `text`.
fn decode_certificates(text: &[u8]) -> Result<Vec<Vec<u8>>, ContentProblem> {
    let sections = pem::sections(text).map_err(content_problem)?;
    if sections.is_empty() {
        return Err(ContentProblem::NoSection);
    }
    if sections.len() > MAX_CERTIFICATES {
        return Err(ContentProblem::TooManyCertificates);
    }
    // One scratch buffer for every section, wiped on return (a key file given
    // as `--cert` is decoded here before it is refused).
    let mut scratch = certificate_buffer(MAX_CERTIFICATE_FILE_BYTES);
    sections
        .iter()
        .map(|section| {
            if section.label != b"CERTIFICATE" {
                return Err(ContentProblem::OtherSection);
            }
            let length = pem::decode(section.body, &mut scratch[..]).map_err(content_problem)?;
            let der = &scratch[..length];
            if der::is_one_sequence(der) {
                Ok(der.to_vec())
            } else {
                Err(ContentProblem::NotCertificate)
            }
        })
        .collect()
}

/// The user PIN of the PIN file at `path` (`--pkcs11-pin-file`), read as
/// the key file is (a regular file, not a symbolic link, the same file once
/// opened, owned by the effective user, of mode 0600 exactly), at most
/// [`MAX_PIN_FILE_BYTES`]: one line of UTF-8 text, its one final newline
/// not part of the PIN, no other control character. The file's bytes are
/// wiped on every return; the PIN is copied once, into the returned
/// [`AuthPin`], wiped on drop.
///
/// # Errors
///
/// [`CredentialError::Io`] as for the key file; [`CredentialError::Refused`]
/// with [`ContentProblem::PinEmpty`] or [`ContentProblem::PinForm`]. No
/// error holds a byte of the file.
pub(super) fn read_pin(path: &Path) -> Result<AuthPin, CredentialError> {
    let flag = CredentialFlag::Pkcs11PinFile;
    let mut buffer = PinFileBuffer::new([0_u8; MAX_PIN_FILE_BYTES + 1]);
    let length = read_file(path, flag, true, &mut buffer[..])?;
    let pin = pin_text(&buffer[..length])
        .map_err(|problem| CredentialError::Refused { flag, problem })?;
    Ok(AuthPin::from(Box::<str>::from(pin)))
}

/// The PIN of a PIN file's `bytes`: the line without its one final
/// newline, UTF-8 text with no control character (`char::is_control`: the
/// C0 controls, DEL and the C1 controls U+0080 to U+009F).
fn pin_text(bytes: &[u8]) -> Result<&str, ContentProblem> {
    let line = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if line.is_empty() {
        return Err(ContentProblem::PinEmpty);
    }
    let text = std::str::from_utf8(line).map_err(|_| ContentProblem::PinForm)?;
    if text.chars().any(char::is_control) {
        return Err(ContentProblem::PinForm);
    }
    Ok(text)
}

/// Checks the PKCS#11 module at `path` (`--pkcs11-module`) before it is
/// loaded: an absolute path, refused before any file is touched when it
/// is not (a relative one would be resolved against the working directory,
/// and a bare name searched for by the loader); a regular file, not a
/// symbolic link (its path is checked with
/// `symlink_metadata`), owned by root or the effective user and not
/// writable by its group or others, on the path and again once opened, as
/// the same file (device and inode). The file is not read, and its
/// directories are not checked. The module is then loaded by its path
/// (`super::pkcs11`): a swap of the file between this check and the load
/// is not caught.
///
/// # Errors
///
/// [`CredentialError::Io`] (exit 3) when the path is not absolute, the file
/// cannot be read, is a symbolic link or not a regular file, has the wrong
/// owner or is writable by its group or others, or changed between its
/// check and its opening.
pub(super) fn check_module(path: &Path) -> Result<(), CredentialError> {
    let flag = CredentialFlag::Pkcs11Module;
    let failure = |problem| CredentialError::Io { flag, problem };
    if !path.is_absolute() {
        return Err(failure(FileProblem::NotAbsolute));
    }
    let unreadable = |err: io::Error| failure(FileProblem::Unreadable(err.kind()));
    let owner = effective_owner().map_err(|err| failure(FileProblem::OwnerUnknown(err.kind())))?;
    let checked = fs::symlink_metadata(path).map_err(unreadable)?;
    if checked.file_type().is_symlink() {
        return Err(failure(FileProblem::SymbolicLink));
    }
    check_module_metadata(&checked, owner).map_err(failure)?;
    let file = File::open(path).map_err(unreadable)?;
    let opened = file.metadata().map_err(unreadable)?;
    check_module_metadata(&opened, owner).map_err(failure)?;
    if !same_file(&checked, &opened) {
        return Err(failure(FileProblem::Changed));
    }
    Ok(())
}

/// The checks of the module's metadata ([`module_check`]).
fn check_module_metadata(metadata: &Metadata, owner: u32) -> Result<(), FileProblem> {
    use std::os::unix::fs::MetadataExt as _;
    module_check(metadata.is_file(), metadata.uid(), metadata.mode(), owner)
}

/// The module's checks: a regular file (`is_file`), its owner `uid` root
/// or `owner` (the effective user), its `mode` with no write bit for its
/// group or others.
fn module_check(is_file: bool, uid: u32, mode: u32, owner: u32) -> Result<(), FileProblem> {
    if !is_file {
        return Err(FileProblem::NotRegularFile);
    }
    if uid != ROOT_UID && uid != owner {
        return Err(FileProblem::ModuleOwner);
    }
    if mode & GROUP_OTHER_WRITE != 0 {
        return Err(FileProblem::Writable);
    }
    Ok(())
}

/// Reads the file at `path` into `buffer`, whose length is the flag's cap
/// plus one, and returns the number of bytes read; `private` asks for the
/// key file's owner and mode.
fn read_file(
    path: &Path,
    flag: CredentialFlag,
    private: bool,
    buffer: &mut [u8],
) -> Result<usize, CredentialError> {
    let failure = |problem| CredentialError::Io { flag, problem };
    let unreadable = |err: io::Error| failure(FileProblem::Unreadable(err.kind()));
    let cap = buffer.len() - 1;
    let owner = if private {
        Some(effective_owner().map_err(|err| failure(FileProblem::OwnerUnknown(err.kind())))?)
    } else {
        None
    };
    let checked = fs::symlink_metadata(path).map_err(unreadable)?;
    if checked.file_type().is_symlink() {
        return Err(failure(FileProblem::SymbolicLink));
    }
    check(&checked, owner, cap).map_err(failure)?;
    let mut file = File::open(path).map_err(unreadable)?;
    let opened = file.metadata().map_err(unreadable)?;
    check(&opened, owner, cap).map_err(failure)?;
    if !same_file(&checked, &opened) {
        return Err(failure(FileProblem::Changed));
    }
    let mut length = 0;
    while length < buffer.len() {
        match file.read(&mut buffer[length..]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(unreadable(err)),
        }
    }
    if length > cap {
        return Err(failure(FileProblem::TooLarge));
    }
    Ok(length)
}

/// The checks of a file's metadata, on its path and again once opened: a
/// regular file, owned by `owner` with mode 0600 when given, of at most
/// `cap` bytes.
fn check(metadata: &Metadata, owner: Option<u32>, cap: usize) -> Result<(), FileProblem> {
    use std::os::unix::fs::MetadataExt as _;
    if !metadata.is_file() {
        return Err(FileProblem::NotRegularFile);
    }
    if let Some(owner) = owner {
        if metadata.uid() != owner {
            return Err(FileProblem::NotOwned);
        }
        if metadata.mode() & 0o7777 != KEY_FILE_MODE {
            return Err(FileProblem::Mode);
        }
    }
    if usize::try_from(metadata.len()).map_or(true, |len| len > cap) {
        return Err(FileProblem::TooLarge);
    }
    Ok(())
}

/// The same device and inode.
fn same_file(checked: &Metadata, opened: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    checked.dev() == opened.dev() && checked.ino() == opened.ino()
}

/// The process's effective UID, as the kernel reports it for a pipe the
/// process creates (as D1's seed file reader reads it: no file is created
/// and no `unsafe` call made).
fn effective_owner() -> io::Result<u32> {
    use std::os::{fd::OwnedFd, unix::fs::MetadataExt as _};
    let (reader, _writer) = io::pipe()?;
    let pipe = File::from(OwnedFd::from(reader));
    Ok(pipe.metadata()?.uid())
}

#[cfg(test)]
mod tests;
