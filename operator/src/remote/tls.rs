//! The remote client's TLS configuration
//! (`docs/proposals/operator-cli-remote.md`, "TLS configuration" and
//! "Client credential and key loading", steps 4 to 6), built from the
//! credential files the [`credential`](super::credential) module read,
//! before any connection.
//!
//! # The configuration
//!
//! - The `aws-lc-rs` provider, its key exchange groups set here, exactly
//!   X25519MLKEM768 then X25519 ([`KX_GROUPS`]): the admin listener's two
//!   groups, the hybrid one first, so a listener that offers both (a
//!   `rustls` server takes the first group in the client's order that it
//!   supports) uses the hybrid one; never the provider's default order or
//!   its `prefer-post-quantum` feature.
//! - TLS 1.3 only: no TLS 1.2, so no downgrade.
//! - Trust: the `--ca` certificates alone, as trust anchors; no system
//!   roots, no root store crate. The server's certificate must hold the
//!   server name (`--server-name`, else the endpoint's host): a DNS name,
//!   sent as SNI, or an IP address, sent as no SNI.
//! - The client's certificate: the `--cert` chain and the `--key` key, given
//!   by a resolver that records that the server asked for it and whether
//!   it offered a signature scheme the key can sign with (if none, the
//!   certificate is not sent and the client sends no request).
//! - ALPN `http/1.1` alone; no resumption: no PSK, no ticket (a random
//!   legacy session ID only); no early data: each connection is a full
//!   handshake with a full check.
//!
//! # The key (steps 4 to 6)
//!
//! The key is loaded by the provider from its PKCS#8 DER, borrowed from the
//! [`ClientKey`]'s own buffer, wiped on drop: an Ed25519 key with
//! `any_eddsa_type`, a P-256 key with `any_ecdsa_type` (the kind is the
//! one the key's own algorithm identifier and curve gave, so the order of
//! the proposal's "`any_eddsa_type`, else `any_ecdsa_type`" is the same;
//! never `any_supported_type`). Its public key, as the provider derives it,
//! must be byte for byte one of the two canonical forms (tasks §13,
//! "Canonical public identity"): `302a300506032b6570032100` then 32 bytes,
//! or `3059301306072a8648ce3d020106082a8648ce3d030107034200` then a 65-byte
//! point whose first byte is `04`, of the key's own kind
//! ([`check_public_key`]). Then the first `--cert` certificate's
//! `SubjectPublicKeyInfo` must be that public key, byte for byte
//! (`CertifiedKey::keys_match`). Any failure is a refused content (exit
//! 1), found before any socket is opened. The [`ClientKey`] is taken by
//! value and dropped, so wiped, on every return of [`ClientTls::new`].
//!
//! The configuration holds the key only as a `rustls` [`SigningKey`], which
//! its resolver hands to the handshake (S9c, the signer seam).
//! [`ClientTls::with_signer`] takes one from the caller, for a key a
//! hardware or OS signer holds; [`ClientTls::with_pkcs11`] takes a PKCS#11
//! token's key (`super::pkcs11`, `--key-source pkcs11`), whose refusals
//! name `--pkcs11-object`.
//!
//! No owned copy of the key's DER is made here, so there is none to wipe
//! (step 6 is met by never making one). **Residuals** (the proposal's):
//! the provider's key pair, which holds the key for as long as the
//! configuration lives, and the copies it made while parsing it, are not
//! wiped by the client (whether AWS-LC clears a key's memory when it frees
//! it is not verified, and nothing here claims it); the copies the system
//! makes (swap, a core dump); a process killed before the drops run.
//!
//! # The certificate chain
//!
//! The certificates after the first in `--cert` (intermediates) are
//! checked as one whole DER `SEQUENCE` each and nothing more: they are
//! sent verbatim, in the file's order, and the server's chain check
//! decides on them (the admin listener takes at most 3 after the leaf). The
//! client checks no CRL and no OCSP for the server's certificate.
//!
//! # Redaction
//!
//! [`ClientTls`] prints its type's name only. A refusal is a
//! [`CredentialError`], which names its flag and the kind of its failure.

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use rustls::{
    ClientConfig, RootCertStore, SignatureScheme,
    client::{ResolvesClientCert, Resumption},
    crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::{CertifiedKey, SigningKey},
    time_provider::{DefaultTimeProvider, TimeProvider},
    version,
};

use super::{
    client::NotSent,
    credential::{CertificateChain, ClientKey, ContentProblem, CredentialError, CredentialFlag},
    der::KeyKind,
    pkcs11::Pkcs11Key,
};

/// The one ALPN protocol the client offers, and the one it requires.
pub const ALPN_HTTP_1_1: &[u8] = b"http/1.1";

/// The canonical Ed25519 public key's prefix: its `SubjectPublicKeyInfo`
/// up to the 32-byte key.
pub(super) const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The bytes of a canonical Ed25519 `SubjectPublicKeyInfo`.
const ED25519_SPKI_BYTES: usize = 44;

/// The canonical P-256 public key's prefix: its `SubjectPublicKeyInfo` up
/// to the 65-byte point.
pub(super) const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The bytes of a canonical P-256 `SubjectPublicKeyInfo`.
const P256_SPKI_BYTES: usize = 91;

/// The first byte of an uncompressed P-256 point.
const UNCOMPRESSED_POINT: u8 = 0x04;

/// The key exchange groups the client offers, in its order of preference.
pub const KX_GROUPS: [&str; 2] = ["X25519MLKEM768", "X25519"];

/// The client's provider: `aws-lc-rs`'s, with exactly the groups of
/// [`KX_GROUPS`], in that order.
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
        ],
        ..aws_lc_rs::default_provider()
    })
}

/// The kind whose canonical form `spki` is, byte for byte, if any: the
/// only two layouts of a `SubjectPublicKeyInfo` the service accepts as a
/// checker's key (`check_accepted_key`, `service/src/identity.rs`; a
/// checker write's `--public-key`, `super::checker_write`). The point's
/// validity is not checked here.
pub(super) fn canonical_kind(spki: &[u8]) -> Option<KeyKind> {
    [KeyKind::Ed25519, KeyKind::EcdsaP256]
        .into_iter()
        .find(|kind| check_public_key(*kind, spki))
}

/// Whether `spki`, of the P-256 layout ([`canonical_kind`]), holds a point
/// on the curve, coordinates below its prime, as the service's `check_ec`
/// requires (`service/src/jwk/point.rs`). The check is `aws-lc-rs`'s,
/// through the provider: an ephemeral key exchange of the `secp256r1` group
/// (`aws_lc_rs::kx_group::SECP256R1`, `SupportedKxGroup::start` and
/// `ActiveKeyExchange::complete`), which completes only with a peer point
/// of the curve; the secret it agrees is dropped. `group` is
/// [`P256_POINT_GROUP`] but in tests.
///
/// # Errors
///
/// [`NotSent::KeyCheck`] when the exchange cannot start (its ephemeral key
/// cannot be made, as when the random source fails): the point is then
/// neither taken nor refused, and the caller sends nothing.
pub(super) fn is_p256_point(spki: &[u8], group: &dyn SupportedKxGroup) -> Result<bool, NotSent> {
    let Some(point) = spki
        .get(P256_SPKI_PREFIX.len()..)
        .filter(|_| spki.len() == P256_SPKI_BYTES && spki.starts_with(&P256_SPKI_PREFIX))
    else {
        return Ok(false);
    };
    let exchange = group.start().map_err(|_| NotSent::KeyCheck)?;
    Ok(exchange.complete(point).is_ok())
}

/// The group whose key exchange checks a P-256 point ([`is_p256_point`]):
/// the provider's `secp256r1`.
pub(super) const P256_POINT_GROUP: &dyn SupportedKxGroup = aws_lc_rs::kx_group::SECP256R1;

/// Whether `spki`, the public key the provider derived from a key of
/// `kind`, is that kind's canonical form, byte for byte (step 4).
fn check_public_key(kind: KeyKind, spki: &[u8]) -> bool {
    match kind {
        KeyKind::Ed25519 => {
            spki.len() == ED25519_SPKI_BYTES && spki.starts_with(&ED25519_SPKI_PREFIX)
        }
        KeyKind::EcdsaP256 => {
            spki.len() == P256_SPKI_BYTES
                && spki.starts_with(&P256_SPKI_PREFIX)
                && spki.get(P256_SPKI_PREFIX.len()) == Some(&UNCOMPRESSED_POINT)
        }
    }
}

/// The client's TLS configuration, of its credential: the `--ca` trust
/// anchors, and its certificate chain with its key loaded by the provider.
/// A fresh `rustls` configuration is made for each connection
/// (`ClientTls::connection_config`), so that each records on its own
/// whether the server asked for the client's certificate. `Debug` prints
/// the type's name only.
pub struct ClientTls {
    roots: Arc<RootCertStore>,
    certified: Arc<CertifiedKey>,
    provider: Arc<CryptoProvider>,
    time: Arc<dyn TimeProvider>,
    /// The PKCS#11 token's key ([`ClientTls::with_pkcs11`]), whose
    /// handshake signature each connection waits for until the command's
    /// deadline at most: each connection's certified key holds its own
    /// copy, with that deadline ([`Pkcs11Key::until`]).
    pkcs11: Option<Pkcs11Key>,
}

impl fmt::Debug for ClientTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientTls(..)")
    }
}

impl ClientTls {
    /// The configuration of the credential: `ca` (`--ca`), `cert`
    /// (`--cert`) and `key` (`--key`, dropped, so wiped, on return), with
    /// the clock `time` (the system's in the binary).
    ///
    /// # Errors
    ///
    /// [`CredentialError::Refused`] (exit 1): of `--ca` when a certificate
    /// cannot be a trust anchor; of `--key` when the provider cannot load
    /// the key, its public key is not the canonical form of its kind, or
    /// it is not the first `--cert` certificate's key; of `--cert` when that
    /// certificate cannot be read.
    pub fn new(
        ca: &CertificateChain,
        cert: &CertificateChain,
        key: ClientKey,
        time: Arc<dyn TimeProvider>,
    ) -> Result<Self, CredentialError> {
        let roots = trust_anchors(ca)?;
        let signer = load_key(&key)?;
        drop(key);
        Self::assemble(CredentialFlag::Key, roots, cert, signer, time)
    }

    /// The signer seam (S9c): [`ClientTls::new`] with the client's key held
    /// by `signer` and never read here, so it need not leave its holder. A
    /// hardware or OS signer adapter enters here (the PKCS#11 one through
    /// [`ClientTls::with_pkcs11`]). Refusals of the signer's key name
    /// `--key`.
    ///
    /// # Errors
    ///
    /// As [`ClientTls::new`]; of `--key` when `signer` gives no public key,
    /// or one in neither canonical form (tasks §13).
    pub fn with_signer(
        ca: &CertificateChain,
        cert: &CertificateChain,
        signer: Arc<dyn SigningKey>,
        time: Arc<dyn TimeProvider>,
    ) -> Result<Self, CredentialError> {
        Self::signed_by(CredentialFlag::Key, ca, cert, signer, time)
    }

    /// The signer seam with the key of a PKCS#11 token (`--key-source
    /// pkcs11`, [`Pkcs11Key`]), on the system's clock, as the binary runs
    /// it. Refusals of the token's key name `--pkcs11-object`.
    ///
    /// # Errors
    ///
    /// As [`ClientTls::with_signer`], its key's refusals of
    /// `--pkcs11-object`.
    pub fn with_pkcs11(
        ca: &CertificateChain,
        cert: &CertificateChain,
        key: Pkcs11Key,
    ) -> Result<Self, CredentialError> {
        let held = key.until(None);
        let tls = Self::signed_by(
            CredentialFlag::Pkcs11Object,
            ca,
            cert,
            Arc::new(key),
            Arc::new(DefaultTimeProvider),
        )?;
        Ok(Self {
            pkcs11: Some(held),
            ..tls
        })
    }

    /// [`ClientTls::with_signer`], its key's refusals naming `flag`.
    fn signed_by(
        flag: CredentialFlag,
        ca: &CertificateChain,
        cert: &CertificateChain,
        signer: Arc<dyn SigningKey>,
        time: Arc<dyn TimeProvider>,
    ) -> Result<Self, CredentialError> {
        let roots = trust_anchors(ca)?;
        if signer
            .public_key()
            .and_then(|spki| canonical_kind(spki.as_ref()))
            .is_none()
        {
            return Err(refused(flag, ContentProblem::PublicKeyForm));
        }
        Self::assemble(flag, roots, cert, signer, time)
    }

    /// The configuration of `roots`, the `cert` chain and `signer`, once
    /// `signer`'s public key is the first certificate's (step 5); a
    /// mismatch names `flag`, the key's.
    fn assemble(
        flag: CredentialFlag,
        roots: RootCertStore,
        cert: &CertificateChain,
        signer: Arc<dyn SigningKey>,
        time: Arc<dyn TimeProvider>,
    ) -> Result<Self, CredentialError> {
        let chain: Vec<CertificateDer<'static>> = cert
            .certificates()
            .map(|certificate| CertificateDer::from(certificate.to_vec()))
            .collect();
        let certified = CertifiedKey::new(chain, signer);
        match certified.keys_match() {
            Ok(()) => {}
            Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch)) => {
                return Err(refused(flag, ContentProblem::KeyMismatch));
            }
            Err(_) => {
                return Err(refused(
                    CredentialFlag::Cert,
                    ContentProblem::CertificateUnreadable,
                ));
            }
        }
        Ok(Self {
            roots: Arc::new(roots),
            certified: Arc::new(certified),
            provider: provider(),
            time,
            pkcs11: None,
        })
    }

    /// [`ClientTls::new`] with the system's clock, as the binary runs it.
    ///
    /// # Errors
    ///
    /// As [`ClientTls::new`].
    pub fn with_system_clock(
        ca: &CertificateChain,
        cert: &CertificateChain,
        key: ClientKey,
    ) -> Result<Self, CredentialError> {
        Self::new(ca, cert, key, Arc::new(DefaultTimeProvider))
    }

    /// A configuration for one connection, and the record of whether the
    /// server asked for the client's certificate on it. A PKCS#11 token's
    /// signature is waited for until `end` at most (the command's
    /// deadline; `None` for no deadline).
    pub(crate) fn connection_config(
        &self,
        end: Option<Instant>,
    ) -> (Arc<ClientConfig>, Arc<CertificateRequest>) {
        let certified = match &self.pkcs11 {
            Some(key) => Arc::new(CertifiedKey::new(
                self.certified.cert.clone(),
                Arc::new(key.until(end)),
            )),
            None => Arc::clone(&self.certified),
        };
        let requested = Arc::new(CertificateRequest {
            certified,
            asked: AtomicBool::new(false),
            usable: AtomicBool::new(false),
        });
        let mut config =
            ClientConfig::builder_with_details(Arc::clone(&self.provider), Arc::clone(&self.time))
                .with_protocol_versions(&[&version::TLS13])
                .expect("the provider has TLS 1.3 cipher suites")
                .with_root_certificates(Arc::clone(&self.roots))
                .with_client_cert_resolver(Arc::clone(&requested) as Arc<dyn ResolvesClientCert>);
        config.alpn_protocols = vec![ALPN_HTTP_1_1.to_vec()];
        config.resumption = Resumption::disabled();
        config.enable_early_data = false;
        (Arc::new(config), requested)
    }
}

fn refused(flag: CredentialFlag, problem: ContentProblem) -> CredentialError {
    CredentialError::Refused { flag, problem }
}

/// The `--ca` certificates as trust anchors.
fn trust_anchors(ca: &CertificateChain) -> Result<RootCertStore, CredentialError> {
    let mut roots = RootCertStore::empty();
    for certificate in ca.certificates() {
        roots
            .add(CertificateDer::from(certificate.to_vec()))
            .map_err(|_| refused(CredentialFlag::Ca, ContentProblem::NotTrustAnchor))?;
    }
    Ok(roots)
}

/// Loads `key` with the provider and checks its public key's form (step 4):
/// the key file's signer.
fn load_key(key: &ClientKey) -> Result<Arc<dyn SigningKey>, CredentialError> {
    let der = PrivatePkcs8KeyDer::from(key.der());
    let loaded = match key.kind() {
        KeyKind::Ed25519 => aws_lc_rs::sign::any_eddsa_type(&der),
        KeyKind::EcdsaP256 => aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(der)),
    }
    .map_err(|_| refused(CredentialFlag::Key, ContentProblem::KeyNotLoadable))?;
    let public_key = loaded
        .public_key()
        .ok_or_else(|| refused(CredentialFlag::Key, ContentProblem::PublicKeyForm))?;
    if !check_public_key(key.kind(), public_key.as_ref()) {
        return Err(refused(CredentialFlag::Key, ContentProblem::PublicKeyForm));
    }
    Ok(loaded)
}

/// The client's certificate resolver for one connection: gives the
/// client's chain and key when the server asks and offers a signature
/// scheme the key can sign with, and records both. When the key can sign
/// with none of the schemes offered, it gives nothing (`rustls` would send
/// an empty certificate either way), and the client refuses the connection
/// before any request byte (`NotSent::NoUsableScheme`).
pub(crate) struct CertificateRequest {
    certified: Arc<CertifiedKey>,
    asked: AtomicBool,
    usable: AtomicBool,
}

impl CertificateRequest {
    /// Whether the server asked for the client's certificate.
    pub(crate) fn asked(&self) -> bool {
        self.asked.load(Ordering::SeqCst)
    }

    /// Whether, when the server last asked, it offered a signature scheme
    /// the client's key can sign with: the certificate was then sent.
    pub(crate) fn usable(&self) -> bool {
        self.usable.load(Ordering::SeqCst)
    }
}

impl fmt::Debug for CertificateRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CertificateRequest(..)")
    }
}

impl ResolvesClientCert for CertificateRequest {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.asked.store(true, Ordering::SeqCst);
        let usable = self.certified.key.choose_scheme(schemes).is_some();
        self.usable.store(usable, Ordering::SeqCst);
        usable.then(|| Arc::clone(&self.certified))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests;
