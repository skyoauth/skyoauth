//! The admin listener's TLS acceptor (S7b-3 of
//! `docs/proposals/s7-admin-listener.md`, sections 7.1 and 7.2): the
//! listener's narrowed `aws-lc-rs` provider ([`provider`]), the client
//! certificate verifier ([`AdminClientVerifier`], one inner `webpki`
//! verifier per configured trust anchor reference), the `ServerConfig`
//! ([`AdminTls::new`]), and the handshake that turns an accepted TCP stream
//! into a [`TlsAccepted`] connection carrying its verified [`AdminPeer`].
//!
//! The admin listener's entry (`admin_http::listen`, S7b-4) builds an
//! [`AdminTls`] from the listener's configuration at start, before it
//! connects to the database, and passes [`AdminTls::handshake`] to the
//! serve loop. It is a child of `serve` so that [`TlsAccepted`] can
//! implement the loop's sealed `Accepted`, and it is the one caller of
//! [`AdminPeer::from_peer_spki`].
//!
//! # The provider
//!
//! `rustls`'s `aws-lc-rs` provider with its default cipher suites, three
//! choices pinned here rather than taken from the provider or its features:
//!
//! - **Key exchange:** exactly X25519MLKEM768 and X25519 ([`KX_GROUPS`]),
//!   whatever the `prefer-post-quantum` feature does to the provider's
//!   defaults. `rustls` 0.23's server takes the first group *in the
//!   client's order* that it supports, so this list decides which groups a
//!   client may use, not which one wins: a client that offers the hybrid
//!   group first gets it, a classical client that offers X25519 first gets
//!   X25519 (classical clients are not refused; a hybrid-only listener is
//!   an open owner choice), and a client offering neither group is refused.
//!   The hybrid group is listed first for completeness only.
//! - **Protocol:** TLS 1.3 only (the note's item 13), set on the
//!   `ServerConfig`; the `tls12` feature stays for the audit sink's client.
//! - **Signature verification** (Q12, V1): the issuer chain families,
//!   selected directly as an allowlist of public key and signature
//!   algorithm identifiers ([`CHAIN_ALGORITHMS`]: Ed25519; ECDSA on P-256,
//!   P-384 and P-521 with SHA-256, -384 and -512; RSA `rsaEncryption` keys
//!   with PKCS#1 v1.5, its absent-parameters form included, and PSS, each
//!   with SHA-256, -384 and -512, the provider's entries for keys of 2048 to
//!   8192 bits), taken from the provider's own table by an explicit match on
//!   each entry's identifiers, never as "the provider's list less ML-DSA";
//!   and the CertificateVerify schemes of the same families
//!   ([`VERIFY_SCHEMES`], the ten of 7.2, the RSA PKCS#1 ones for
//!   certificate signatures only). ML-DSA, the one family of the provider's
//!   table outside the list today, is on the named refused list
//!   ([`REFUSED_ALGORITHMS`], [`REFUSED_SCHEMES`]); a unit test fails when
//!   the provider's table holds a family on neither list.
//!
//! # The client certificate
//!
//! [`AdminClientVerifier::verify_client_cert`], in the handshake: at most
//! [`MAX_INTERMEDIATES`] intermediates, else refused before any bundle is
//! tried ([`ChainTooLong`]); the chain must verify, for client
//! authentication at the handshake's time, under at least one configured
//! bundle (the inner verifiers, in reference order; else the first refusal
//! that is not `UnknownIssuer`, or `UnknownIssuer`; a `webpki` budget error
//! ends the loop at once). "For client authentication" is `webpki`'s
//! `KeyUsage::client_auth()`, required only if present, on the leaf and
//! on each intermediate of the path: a certificate with an extended key
//! usage extension must list `clientAuth` (a `serverAuth`-only leaf is
//! refused), and one with no such extension passes (requiring it is an
//! open owner choice);
//! then the leaf's key must be an identity key, Ed25519 or ECDSA P-256 in
//! its one form (`canonical_public_identity_with_algorithm`), else
//! `ApplicationVerificationFailure` (alert `access_denied`). Client
//! authentication is mandatory, the CertificateRequest names no CA (Q14),
//! and its `signature_algorithms` is [`VERIFY_SCHEMES`]. The signature
//! algorithm policy refuses nothing here (Q8): slice 4 refuses a `blocked`
//! operator credential per request, in the anchored check
//! ([`AdminPeer::check_anchor`]), and no handshake alert for it is built;
//! one would be a defence in depth, deferred, where the leaf's algorithm is
//! known, keyed by its policy key.
//!
//! # After the handshake
//!
//! [`AdminTls::accept`] closes a connection whose negotiated ALPN protocol
//! is not `http/1.1` (Q14: a client without ALPN is refused too). The peer:
//! the leaf the client presented, the intermediates after it, the set of
//! references whose bundle's verifier accepts that chain at the acceptor's
//! time (the same clock as the `ServerConfig`'s), recomputed since the
//! verifier hands nothing over; an empty set closes the connection, and
//! only then is [`AdminPeer::from_peer_spki`] called, with the leaf's DER
//! `SubjectPublicKeyInfo` and that set. A [`TlsAccepted`] carries the TLS
//! stream and the peer only: never the certificate, the chain, the server
//! name or the source address.
//!
//! No session tickets, no stateful resumption, no early data: each
//! connection is a full handshake.
//!
//! Logging: a refused handshake at DEBUG with a reason class only, never a
//! certificate, a name, a reference or an address: its one line (the serve
//! loop logs a handshake past its timeout only).

use std::{
    collections::BTreeSet,
    fmt, io,
    pin::Pin,
    sync::{Arc, LazyLock},
};

use tokio::net::TcpStream;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        CertificateError, DigitallySignedStruct, DistinguishedName, Error, OtherError,
        PeerIncompatible, RootCertStore, ServerConfig, ServerConnection, SignatureScheme,
        client::danger::HandshakeSignatureValid,
        crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls13_signature},
        pki_types::{
            AlgorithmIdentifier, CertificateDer, PrivateKeyDer, SignatureVerificationAlgorithm,
            SubjectPublicKeyInfoDer, UnixTime, alg_id,
        },
        server::{
            NoServerSessionStorage, ParsedCertificate, WebPkiClientVerifier,
            danger::{ClientCertVerified, ClientCertVerifier},
        },
        time_provider::{DefaultTimeProvider, TimeProvider},
        version,
    },
    server::TlsStream,
};

#[cfg(test)]
use tokio_rustls::rustls::NamedGroup;

use super::super::config::listener::{AdminListenerConfig, ListenerConfigError};
use super::{Accepted, AdminPeer, sealed};
use crate::identity::{IdentityError, canonical_public_identity_with_algorithm};

/// The listener's key exchange groups, exactly: the hybrid post-quantum
/// group and X25519 (listed hybrid first for completeness only; the
/// client's order picks between them). The unit tests' statement of
/// [`provider`]'s groups, which a test compares with them.
#[cfg(test)]
pub(in crate::admin_http) const KX_GROUPS: [NamedGroup; 2] =
    [NamedGroup::X25519MLKEM768, NamedGroup::X25519];

/// The one ALPN protocol the listener serves.
const HTTP_1_1: &[u8] = b"http/1.1";

/// The most intermediate certificates a client may send after its leaf.
/// A longer chain is refused before any bundle's verifier sees it
/// ([`ChainTooLong`]): each inner verifier's path build tries every
/// ordering of the intermediates whose names match, within `webpki`'s
/// budget of 200,000 path-build calls and 100 signature checks per call,
/// so a chain of 40 same-subject CA certificates cost about 65 ms of
/// handshake CPU under one bundle and about 1 s under 16 (measured in the
/// review of PR #393). With 3 at most, a call builds at most 16 partial
/// paths (the leaf alone, then 3 + 3·2 + 3·2·1), each ending in one
/// signature check per anchor of the name it reaches (at a cap of 4 it
/// was 65; S7 note 7.2, Cost, has the measured figures). The fixtures'
/// longest chain sends 2 (the cross-certified one), and a deployment's
/// root, two issuing CAs and leaf sends at most 2 as well.
pub(in crate::admin_http) const MAX_INTERMEDIATES: usize = 3;

/// `webpki`'s budget errors, which end its path build at once. `rustls` has
/// no variant for them: it passes them on as [`CertificateError::Other`],
/// and [`is_budget`] matches the text of that error, which is `webpki`'s
/// one `Display` (the variant's name); a downcast to `webpki::Error` would
/// need a direct `webpki` dependency, which the service does not have.
/// Only the first of the three is pinned by a real error, in a unit test
/// (`a_budget_error_ends_the_bundle_loop`): the path-build budget (200,000
/// calls) cannot be reached within [`MAX_INTERMEDIATES`], and the
/// name-constraint budget is spent only once a path's signatures verify up
/// to a CA, which a crafted chain cannot reach without a CA's signature.
/// The other two are `webpki`'s names for its other budgets, read in its
/// source (0.103), not seen here.
const BUDGET_ERRORS: [&str; 3] = [
    "MaximumSignatureChecksExceeded",
    "MaximumPathBuildCallsExceeded",
    "MaximumNameConstraintComparisonsExceeded",
];

/// Whether `error` is one of [`BUDGET_ERRORS`].
fn is_budget(error: &Error) -> bool {
    matches!(
        error,
        Error::InvalidCertificate(CertificateError::Other(other))
            if BUDGET_ERRORS.contains(&other.to_string().as_str())
    )
}

/// The verifier's refusal of a chain of more than [`MAX_INTERMEDIATES`]
/// intermediates, as the inner error of a [`CertificateError::Other`]
/// (alert `certificate_unknown`); [`Refusal::of`] gives it as
/// [`Refusal::ChainTooLong`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::admin_http) struct ChainTooLong;

impl fmt::Display for ChainTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the client sent more intermediate certificates than the listener takes")
    }
}

impl std::error::Error for ChainTooLong {}

impl ChainTooLong {
    /// The verifier's error.
    fn error() -> Error {
        Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(Self))))
    }

    /// Whether `error` is the verifier's error.
    fn is(error: &Error) -> bool {
        matches!(
            error,
            Error::InvalidCertificate(CertificateError::Other(other))
                if other.0.downcast_ref::<Self>().is_some()
        )
    }
}

/// `sha256WithRSAEncryption` with its parameters absent, which RFC 4055
/// requires a verifier to accept as well as the `NULL` form
/// (`alg_id::RSA_PKCS1_SHA256`).
const RSA_PKCS1_SHA256_ABSENT_PARAMS: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
]);
/// `sha384WithRSAEncryption`, parameters absent.
const RSA_PKCS1_SHA384_ABSENT_PARAMS: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c,
]);
/// `sha512WithRSAEncryption`, parameters absent.
const RSA_PKCS1_SHA512_ABSENT_PARAMS: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d,
]);

/// The issuer chain families of Q12, selected directly: each verification
/// algorithm the listener takes on a client's chain, as its public key
/// algorithm and its signature algorithm. The RSA entries are the
/// provider's 2048-to-8192-bit ones (the key size is not in the
/// identifiers; the provider's table has no other RSA entries today).
pub(in crate::admin_http) const CHAIN_ALGORITHMS: [(AlgorithmIdentifier, AlgorithmIdentifier); 19] = [
    (alg_id::ED25519, alg_id::ED25519),
    (alg_id::ECDSA_P256, alg_id::ECDSA_SHA256),
    (alg_id::ECDSA_P256, alg_id::ECDSA_SHA384),
    (alg_id::ECDSA_P256, alg_id::ECDSA_SHA512),
    (alg_id::ECDSA_P384, alg_id::ECDSA_SHA256),
    (alg_id::ECDSA_P384, alg_id::ECDSA_SHA384),
    (alg_id::ECDSA_P384, alg_id::ECDSA_SHA512),
    (alg_id::ECDSA_P521, alg_id::ECDSA_SHA256),
    (alg_id::ECDSA_P521, alg_id::ECDSA_SHA384),
    (alg_id::ECDSA_P521, alg_id::ECDSA_SHA512),
    (alg_id::RSA_ENCRYPTION, alg_id::RSA_PKCS1_SHA256),
    (alg_id::RSA_ENCRYPTION, alg_id::RSA_PKCS1_SHA384),
    (alg_id::RSA_ENCRYPTION, alg_id::RSA_PKCS1_SHA512),
    (alg_id::RSA_ENCRYPTION, RSA_PKCS1_SHA256_ABSENT_PARAMS),
    (alg_id::RSA_ENCRYPTION, RSA_PKCS1_SHA384_ABSENT_PARAMS),
    (alg_id::RSA_ENCRYPTION, RSA_PKCS1_SHA512_ABSENT_PARAMS),
    (alg_id::RSA_ENCRYPTION, alg_id::RSA_PSS_SHA256),
    (alg_id::RSA_ENCRYPTION, alg_id::RSA_PSS_SHA384),
    (alg_id::RSA_ENCRYPTION, alg_id::RSA_PSS_SHA512),
];

/// The provider's verification algorithms the listener refuses by name
/// (Q12): ML-DSA-44, -65 and -87, on the client's chain and as a
/// CertificateVerify. A family on neither this list nor
/// [`CHAIN_ALGORITHMS`] fails the unit test that reads the provider's
/// table.
#[cfg(test)]
pub(in crate::admin_http) const REFUSED_ALGORITHMS: [(AlgorithmIdentifier, AlgorithmIdentifier);
    3] = [
    (alg_id::ML_DSA_44, alg_id::ML_DSA_44),
    (alg_id::ML_DSA_65, alg_id::ML_DSA_65),
    (alg_id::ML_DSA_87, alg_id::ML_DSA_87),
];

/// The CertificateRequest's `signature_algorithms`, in this order (the
/// identity schemes first): the schemes of the approved families (7.2,
/// ruled with Q12). `rustls` sends no `signature_algorithms_cert`, so this
/// list also governs the signatures in the client's certificates (RFC 8446
/// section 4.2.3); the three RSA PKCS#1 schemes are for those only, since
/// TLS 1.3 refuses them in a CertificateVerify.
pub(in crate::admin_http) const VERIFY_SCHEMES: [SignatureScheme; 10] = [
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
];

/// The listener's `VERIFY_SCHEMES` as their TLS wire codes (`u16`, the
/// `SignatureScheme` code points of RFC 8446 section 4.2.3), in order: the
/// list the listener's client certificate verifier hands `rustls`
/// (`supported_verify_schemes`), all ten, the three RSA PKCS#1 schemes
/// included. A read-only accessor for the scenario tests (`tests/`), which
/// compare their own copy with it; wire codes, so no `rustls` type is part
/// of the public API. Re-exported, hidden, as
/// `admin_http::verify_scheme_codes_for_tests`.
#[must_use]
pub fn verify_scheme_codes_for_tests() -> Vec<u16> {
    VERIFY_SCHEMES
        .iter()
        .map(|scheme| u16::from(*scheme))
        .collect()
}

/// The provider's schemes the listener refuses by name (Q12).
#[cfg(test)]
pub(in crate::admin_http) const REFUSED_SCHEMES: [SignatureScheme; 3] = [
    SignatureScheme::ML_DSA_44,
    SignatureScheme::ML_DSA_65,
    SignatureScheme::ML_DSA_87,
];

/// The CertificateVerify schemes of the leaf identity keys: once the leaf
/// is Ed25519 or ECDSA P-256 only these can verify, and the verifier
/// refuses every other one before it delegates (a second check).
const IDENTITY_SCHEMES: [SignatureScheme; 2] = [
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

/// The listener's signature verification: [`CHAIN_ALGORITHMS`] and
/// [`VERIFY_SCHEMES`] taken from the `aws-lc-rs` provider's table, built
/// and leaked once per process (the provider's type holds `'static`
/// slices).
static VERIFY_ALGORITHMS: LazyLock<WebPkiSupportedAlgorithms> = LazyLock::new(|| {
    let table = aws_lc_rs::default_provider().signature_verification_algorithms;
    let all: Vec<&'static dyn SignatureVerificationAlgorithm> = table
        .all
        .iter()
        .copied()
        .filter(|algorithm| selected(*algorithm))
        .collect();
    let mapping: Vec<(
        SignatureScheme,
        &'static [&'static dyn SignatureVerificationAlgorithm],
    )> = VERIFY_SCHEMES
        .iter()
        .map(|scheme| {
            let algorithms: Vec<&'static dyn SignatureVerificationAlgorithm> = table
                .mapping
                .iter()
                .filter(|(mapped, _)| mapped == scheme)
                .flat_map(|(_, algorithms)| algorithms.iter().copied())
                .filter(|algorithm| selected(*algorithm))
                .collect();
            assert!(
                !algorithms.is_empty(),
                "the provider verifies each listed scheme"
            );
            let algorithms: &'static [&'static dyn SignatureVerificationAlgorithm] =
                algorithms.leak();
            (*scheme, algorithms)
        })
        .collect();
    WebPkiSupportedAlgorithms {
        all: all.leak(),
        mapping: mapping.leak(),
    }
});

/// Whether `algorithm` is one of [`CHAIN_ALGORITHMS`].
fn selected(algorithm: &dyn SignatureVerificationAlgorithm) -> bool {
    CHAIN_ALGORITHMS.contains(&(algorithm.public_key_alg_id(), algorithm.signature_alg_id()))
}

/// The listener's provider (see the module docs): the `aws-lc-rs`
/// provider's cipher suites, key provider and random source, with
/// [`KX_GROUPS`] and the narrowed signature verification. The server key is
/// loaded with it (the listener's configuration, and `with_single_cert`).
pub(in crate::admin_http) fn provider() -> Arc<CryptoProvider> {
    let groups = [
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
    ];
    Arc::new(CryptoProvider {
        kx_groups: groups.to_vec(),
        signature_verification_algorithms: *VERIFY_ALGORITHMS,
        ..aws_lc_rs::default_provider()
    })
}

/// One configured trust anchor reference and its bundle's verifier.
#[derive(Debug)]
struct InnerVerifier {
    reference: String,
    verifier: Arc<dyn ClientCertVerifier>,
}

/// The listener's client certificate verifier (7.2; see the module docs).
#[derive(Debug)]
pub(in crate::admin_http) struct AdminClientVerifier {
    /// One per configured reference, in reference order.
    inner: Vec<InnerVerifier>,
}

impl AdminClientVerifier {
    /// The verifier of `bundles`, each a reference and its CA bundle's
    /// trust anchors, with the listener's `provider`: one `webpki` client
    /// verifier per bundle, client authentication required, no CRLs.
    fn new<'a>(
        bundles: impl IntoIterator<Item = (&'a str, &'a RootCertStore)>,
        provider: &Arc<CryptoProvider>,
    ) -> Self {
        let inner = bundles
            .into_iter()
            .map(|(reference, roots)| InnerVerifier {
                reference: reference.to_owned(),
                verifier: WebPkiClientVerifier::builder_with_provider(
                    Arc::new(roots.clone()),
                    Arc::clone(provider),
                )
                .clear_root_hint_subjects()
                .build()
                .expect("a configured bundle holds at least one trust anchor"),
            })
            .collect();
        Self { inner }
    }

    /// The chain check: `Ok` when the chain verifies under at least one
    /// bundle at `now`; else the first refusal that is not `UnknownIssuer`
    /// (an expired leaf, a chain signature outside the families, a leaf not
    /// for client authentication), or `UnknownIssuer`. A `webpki` budget
    /// error ([`BUDGET_ERRORS`]) ends the loop at once: the next bundles
    /// are not tried, so a chain that exhausts one verifier's budget costs
    /// one budget, not one per bundle.
    fn verify_chain(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), Error> {
        let unknown = Error::InvalidCertificate(CertificateError::UnknownIssuer);
        let mut refusal = unknown.clone();
        for inner in &self.inner {
            match inner
                .verifier
                .verify_client_cert(end_entity, intermediates, now)
            {
                Ok(_) => return Ok(()),
                Err(error) if is_budget(&error) => return Err(error),
                Err(error) if refusal == unknown => refusal = error,
                Err(_) => {}
            }
        }
        Err(refusal)
    }

    /// The set of references: every configured reference whose bundle's
    /// verifier accepts the chain at `now` (more than one through
    /// cross-certification, Q13), each once.
    ///
    /// # Errors
    ///
    /// A `webpki` budget error ([`BUDGET_ERRORS`]) of any bundle, at once,
    /// as in [`Self::verify_chain`]: it is not read as "this bundle does not
    /// verify the chain", so the bundles' order cannot change the outcome.
    /// With one bundle that accepts a chain and another whose budget it
    /// exhausts, the handshake's pass stops at whichever comes first (`Ok`
    /// or the budget error) and this pass meets the budget error in either
    /// order: the connection is refused both ways.
    fn references(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<BTreeSet<String>, Error> {
        // Only a chain that passed the handshake, and so the cap, gets here.
        debug_assert!(intermediates.len() <= MAX_INTERMEDIATES);
        let mut references = BTreeSet::new();
        for inner in &self.inner {
            match inner
                .verifier
                .verify_client_cert(end_entity, intermediates, now)
            {
                Ok(_) => {
                    references.insert(inner.reference.clone());
                }
                Err(error) if is_budget(&error) => return Err(error),
                Err(_) => {}
            }
        }
        Ok(references)
    }
}

impl ClientCertVerifier for AdminClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    /// None (Q14): the remote client presents its one certificate, and the
    /// names would only list the deployment's CAs to an unauthenticated
    /// peer.
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        // The cap, before any bundle's verifier is called.
        if intermediates.len() > MAX_INTERMEDIATES {
            return Err(ChainTooLong::error());
        }
        self.verify_chain(end_entity, intermediates, now)?;
        let spki = ParsedCertificate::try_from(end_entity)?.subject_public_key_info();
        // The leaf rule: an identity key (Ed25519 or ECDSA P-256 in its one
        // form), whatever its issuer's family. A handshake refusal of a
        // `blocked` key (signature algorithm policy, slice 4) would go here,
        // keyed by the policy key of the algorithm this returns (Q8); it is
        // deferred, not built: the anchored check refuses such a credential
        // at every request.
        canonical_public_identity_with_algorithm(spki.as_ref()).map_err(|_| {
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        })?;
        Ok(ClientCertVerified::assertion())
    }

    /// Unreachable: the listener is TLS 1.3 only.
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    /// The identity schemes only (a second check: the leaf's key already
    /// is one), then the narrowed verification.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if !IDENTITY_SCHEMES.contains(&dss.scheme) {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        verify_tls13_signature(message, cert, dss, &VERIFY_ALGORITHMS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        VERIFY_ALGORITHMS.supported_schemes()
    }
}

/// Why [`AdminTls::accept`] refused a connection.
#[derive(Debug, Clone, PartialEq)]
pub(in crate::admin_http) enum Refusal {
    /// The TLS handshake failed with `rustls`'s error: a client chain or
    /// leaf refused, no client certificate, no protocol, group or ALPN
    /// protocol in common.
    Tls(Error),
    /// The client sent more than [`MAX_INTERMEDIATES`] intermediates: the
    /// verifier's [`ChainTooLong`], refused before any bundle was tried.
    ChainTooLong,
    /// A bundle's `webpki` verifier ran out of its budget on the client's
    /// chain ([`BUDGET_ERRORS`]), in the handshake or in the collection of
    /// the references after it.
    OverBudget,
    /// The stream failed outside TLS (a reset, an early end).
    Io(io::ErrorKind),
    /// The negotiated ALPN protocol is not `http/1.1`, or there is none.
    NotHttp11,
    /// No client certificate after the handshake (unreachable: client
    /// authentication is mandatory).
    NoCertificate,
    /// The chain verifies under no configured reference at the acceptor's
    /// time (it expired between the two checks, say).
    NoReference,
    /// `AdminPeer::from_peer_spki` refused the leaf's key (unreachable: the
    /// verifier's leaf rule is the same).
    Identity(IdentityError),
}

impl Refusal {
    /// The refusal of a failed handshake's `error`.
    fn of(error: &io::Error) -> Self {
        match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Error>())
        {
            Some(tls) => Self::of_tls(tls),
            None => Self::Io(error.kind()),
        }
    }

    /// The refusal of `rustls`'s `error`, the verifier's own two read out
    /// of [`CertificateError::Other`].
    fn of_tls(error: &Error) -> Self {
        if ChainTooLong::is(error) {
            Self::ChainTooLong
        } else if is_budget(error) {
            Self::OverBudget
        } else {
            Self::Tls(error.clone())
        }
    }

    /// The reason class a DEBUG line names: nothing of the peer.
    fn class(&self) -> &'static str {
        match self {
            Self::Tls(Error::InvalidCertificate(_) | Error::NoCertificatesPresented)
            | Self::NoCertificate
            | Self::NoReference
            | Self::Identity(_) => "client certificate refused",
            Self::ChainTooLong => "client chain over the intermediate cap",
            Self::OverBudget => "client chain over the path-building budget",
            Self::Tls(_) => "TLS handshake failed",
            Self::Io(_) => "stream failed during the handshake",
            Self::NotHttp11 => "ALPN protocol is not http/1.1",
        }
    }
}

/// A connection the TLS acceptor accepted: the TLS stream and the verified
/// peer, nothing else.
pub(in crate::admin_http) struct TlsAccepted {
    stream: TlsStream<TcpStream>,
    peer: AdminPeer,
}

impl sealed::Sealed for TlsAccepted {}

impl Accepted for TlsAccepted {
    type Io = TlsStream<TcpStream>;

    fn peer(&self) -> AdminPeer {
        self.peer.clone()
    }

    fn into_io(self) -> TlsStream<TcpStream> {
        self.stream
    }
}

/// The handshake's future, as the serve loop takes it.
pub(in crate::admin_http) type Handshaking =
    Pin<Box<dyn Future<Output = Option<TlsAccepted>> + Send>>;

/// The listener's TLS: the `ServerConfig`'s acceptor, the client verifier
/// it holds (for the set of references after the handshake) and the clock
/// both read.
#[derive(Clone)]
pub(in crate::admin_http) struct AdminTls {
    acceptor: TlsAcceptor,
    verifier: Arc<AdminClientVerifier>,
    clock: Arc<dyn TimeProvider>,
}

impl AdminTls {
    /// The listener's TLS of `config`, on the system clock.
    ///
    /// # Errors
    ///
    /// [`ListenerConfigError::ServerKeyMismatch`] when the server key does
    /// not match the first certificate of the chain, and
    /// [`ListenerConfigError::UnsupportedServerKey`] when the provider
    /// cannot load it (the configuration's parse has refused that already).
    pub(in crate::admin_http) fn new(
        config: &AdminListenerConfig,
    ) -> Result<Self, ListenerConfigError> {
        Self::build(
            config.server_chain(),
            config.server_key(),
            config
                .trust_anchors()
                .iter()
                .map(|bundle| (bundle.reference(), bundle.roots())),
            Arc::new(DefaultTimeProvider),
        )
    }

    /// [`AdminTls::new`] of its parts, on `clock`.
    fn build<'a>(
        server_chain: &[CertificateDer<'static>],
        server_key: &PrivateKeyDer<'static>,
        bundles: impl IntoIterator<Item = (&'a str, &'a RootCertStore)>,
        clock: Arc<dyn TimeProvider>,
    ) -> Result<Self, ListenerConfigError> {
        let provider = provider();
        let verifier = Arc::new(AdminClientVerifier::new(bundles, &provider));
        let mut config = ServerConfig::builder_with_details(provider, Arc::clone(&clock))
            .with_protocol_versions(&[&version::TLS13])
            .expect("the provider has TLS 1.3 cipher suites")
            .with_client_cert_verifier(Arc::clone(&verifier) as Arc<dyn ClientCertVerifier>)
            .with_single_cert(server_chain.to_vec(), server_key.clone_key())
            .map_err(|error| match error {
                Error::InconsistentKeys(_) => ListenerConfigError::ServerKeyMismatch,
                _ => ListenerConfigError::UnsupportedServerKey,
            })?;
        config.alpn_protocols = vec![HTTP_1_1.to_vec()];
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            verifier,
            clock,
        })
    }

    /// The serve loop's handshake: [`AdminTls::accept`], a refusal logged
    /// at DEBUG with its reason class and given as `None` (the loop logs
    /// nothing more for it).
    pub(in crate::admin_http) fn handshake(
        &self,
    ) -> impl Fn(TcpStream) -> Handshaking + Clone + use<> {
        let tls = self.clone();
        move |stream: TcpStream| {
            let tls = tls.clone();
            Box::pin(async move {
                tls.accept(stream)
                    .await
                    .inspect_err(|refusal| {
                        tracing::debug!(
                            class = refusal.class(),
                            "an admin TLS handshake was refused"
                        );
                    })
                    .ok()
            })
        }
    }

    /// The handshake of `stream`, then the ALPN check and the peer (see the
    /// module docs).
    ///
    /// # Errors
    ///
    /// The [`Refusal`]; the stream is dropped (closed) with it.
    pub(in crate::admin_http) async fn accept(
        &self,
        stream: TcpStream,
    ) -> Result<TlsAccepted, Refusal> {
        let stream = self
            .acceptor
            .accept(stream)
            .await
            .map_err(|error| Refusal::of(&error))?;
        let (_, connection) = stream.get_ref();
        if connection.alpn_protocol() != Some(HTTP_1_1) {
            return Err(Refusal::NotHttp11);
        }
        let now = self
            .clock
            .current_time()
            .ok_or(Refusal::Tls(Error::FailedToGetCurrentTime))?;
        let peer = self.peer_of(connection, now)?;
        Ok(TlsAccepted { stream, peer })
    }

    /// The peer of a handshaken `connection` at `now`: built only from a
    /// chain that verifies under at least one configured reference.
    fn peer_of(&self, connection: &ServerConnection, now: UnixTime) -> Result<AdminPeer, Refusal> {
        let (spki, references) = self.verified(connection, now)?;
        AdminPeer::from_peer_spki(spki.as_ref(), references).map_err(Refusal::Identity)
    }

    /// The leaf's `SubjectPublicKeyInfo` and the set of references of the
    /// chain `connection`'s client presented, at `now`; refused when the
    /// set is empty.
    fn verified(
        &self,
        connection: &ServerConnection,
        now: UnixTime,
    ) -> Result<(SubjectPublicKeyInfoDer<'static>, BTreeSet<String>), Refusal> {
        let (leaf, intermediates) = connection
            .peer_certificates()
            .and_then(<[CertificateDer<'static>]>::split_first)
            .ok_or(Refusal::NoCertificate)?;
        let references = self
            .verifier
            .references(leaf, intermediates, now)
            .map_err(|error| Refusal::of_tls(&error))?;
        if references.is_empty() {
            return Err(Refusal::NoReference);
        }
        let spki = ParsedCertificate::try_from(leaf)
            .map_err(Refusal::Tls)?
            .subject_public_key_info();
        Ok((spki, references))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use axum::{Router, routing::get};
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
        sync::oneshot,
    };
    use tokio_rustls::{
        TlsConnector, client,
        rustls::{
            ClientConfig, ExtendedKeyPurpose, HandshakeKind, ProtocolVersion,
            SupportedProtocolVersion,
            client::ResolvesClientCert,
            crypto::SupportedKxGroup,
            internal::msgs::codec::Codec as _,
            pki_types::{InvalidSignature, ServerName, SubjectPublicKeyInfoDer},
            sign::CertifiedKey,
        },
    };

    use super::super::{Deadlines, ServeLimits, serve_router, stub::Served};
    use super::*;
    use crate::admin_http::OPERATORS;
    use crate::audit_sink::test_acceptor::Fixture;
    use crate::audit_sink::{pem_certificates, pem_private_key};
    use crate::identity::canonical_public_identity;

    /// The fixture's clock, 2026-06-01, at which every good certificate is
    /// valid.
    const CLOCK: u64 = 1_780_272_000;
    /// The `notAfter` of the client leaves and CAs, 2126-01-01.
    const NOT_AFTER: u64 = 4_922_899_200;
    /// Their `notBefore`, 2026-01-01.
    const NOT_BEFORE: u64 = 1_767_225_600;
    /// The `notAfter` of `client_expired`, 2026-02-01.
    const EXPIRED_NOT_AFTER: u64 = 1_769_904_000;

    /// The CertificateRequest's schemes as a client's resolver sees them.
    /// The server sends all ten of [`VERIFY_SCHEMES`]; the client's
    /// `rustls` drops the three RSA PKCS#1 ones (TLS 1.3 allows them in no
    /// CertificateVerify) before it calls the resolver, leaving these.
    const TLS13_SCHEMES: [SignatureScheme; 7] = [
        SignatureScheme::ED25519,
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_NISTP521_SHA512,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
    ];

    #[derive(Debug)]
    struct FixedClock(UnixTime);

    impl TimeProvider for FixedClock {
        fn current_time(&self) -> Option<UnixTime> {
            Some(self.0)
        }
    }

    fn at(seconds: u64) -> UnixTime {
        UnixTime::since_unix_epoch(Duration::from_secs(seconds))
    }

    fn clock(seconds: u64) -> Arc<dyn TimeProvider> {
        Arc::new(FixedClock(at(seconds)))
    }

    fn certificates(fixture: &Fixture, names: &[&str]) -> Vec<CertificateDer<'static>> {
        names
            .iter()
            .flat_map(|name| pem_certificates(fixture.certificate(name).as_bytes()).unwrap())
            .collect()
    }

    fn private_key(fixture: &Fixture, name: &str) -> PrivateKeyDer<'static> {
        pem_private_key(fixture.private_key(name).as_bytes()).unwrap()
    }

    fn roots(fixture: &Fixture, name: &str) -> RootCertStore {
        roots_of(fixture, &[name])
    }

    /// A bundle of the CAs `names`, each once.
    fn roots_of(fixture: &Fixture, names: &[&str]) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        let (added, ignored) = roots.add_parsable_certificates(certificates(fixture, names));
        assert_eq!((added, ignored), (names.len(), 0));
        roots
    }

    /// The listener's TLS with the `server_localhost` chain and key, the
    /// references `bundles` (each a reference and its CA's fixture name)
    /// and the clock at `seconds`.
    fn server_with(bundles: &[(&str, &str)], seconds: u64) -> AdminTls {
        let bundles: Vec<(&str, [&str; 1])> = bundles
            .iter()
            .map(|(reference, ca)| (*reference, [*ca]))
            .collect();
        let bundles: Vec<(&str, &[&str])> = bundles
            .iter()
            .map(|(reference, cas)| (*reference, &cas[..]))
            .collect();
        server_of(&bundles, seconds)
    }

    /// [`server_with`] of bundles of any number of CAs (each a reference
    /// and its CAs' fixture names).
    fn server_of(bundles: &[(&str, &[&str])], seconds: u64) -> AdminTls {
        let fixture = Fixture::load();
        let stores: Vec<(&str, RootCertStore)> = bundles
            .iter()
            .map(|(reference, cas)| (*reference, roots_of(&fixture, cas)))
            .collect();
        AdminTls::build(
            &certificates(&fixture, &["server_localhost", "server_ca"]),
            &private_key(&fixture, "server_localhost"),
            stores.iter().map(|(reference, roots)| (*reference, roots)),
            clock(seconds),
        )
        .unwrap_or_else(|error| panic!("{error}"))
    }

    /// The references of `Setup::full` in the configuration's tests:
    /// `ops-a` (the client CA) and `ops-b` (the unrelated CA), at the
    /// fixture's clock.
    fn server() -> AdminTls {
        server_with(&[("ops-a", "client_ca"), ("ops-b", "unrelated_ca")], CLOCK)
    }

    /// What a client was asked for: the CertificateRequest's CA names and
    /// signature schemes (as the client saw them).
    type Requested = Vec<(Vec<Vec<u8>>, Vec<SignatureScheme>)>;

    /// The test client's certificate: presented as given (the key is not
    /// checked against the leaf), and every request recorded.
    #[derive(Debug)]
    struct Presenting {
        key: Option<Arc<CertifiedKey>>,
        requested: Mutex<Requested>,
    }

    impl ResolvesClientCert for Presenting {
        fn resolve(
            &self,
            root_hint_subjects: &[&[u8]],
            sigschemes: &[SignatureScheme],
        ) -> Option<Arc<CertifiedKey>> {
            self.requested.lock().unwrap().push((
                root_hint_subjects
                    .iter()
                    .map(|hint| hint.to_vec())
                    .collect(),
                sigschemes.to_vec(),
            ));
            self.key.clone()
        }

        fn has_certs(&self) -> bool {
            self.key.is_some()
        }
    }

    /// A test client: its provider, protocol versions, ALPN protocols and
    /// certificate.
    struct Client {
        provider: CryptoProvider,
        versions: Vec<&'static SupportedProtocolVersion>,
        alpn: Vec<Vec<u8>>,
        chain: Vec<CertificateDer<'static>>,
        key: Option<PrivateKeyDer<'static>>,
    }

    impl Client {
        /// A TLS 1.3 and 1.2 client of `aws-lc-rs`'s default provider,
        /// offering `http/1.1`, presenting the fixture leaf `name` (its
        /// key, its certificate alone).
        fn of(name: &str) -> Self {
            let fixture = Fixture::load();
            Self::presenting(certificates(&fixture, &[name]), private_key(&fixture, name))
        }

        fn presenting(chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Self {
            Self {
                provider: aws_lc_rs::default_provider(),
                versions: vec![&version::TLS13, &version::TLS12],
                alpn: vec![HTTP_1_1.to_vec()],
                chain,
                key: Some(key),
            }
        }

        /// A client that presents no certificate.
        fn anonymous() -> Self {
            Self {
                key: None,
                ..Self::of("client_ed25519")
            }
        }

        fn groups(mut self, groups: &[&'static dyn SupportedKxGroup]) -> Self {
            self.provider.kx_groups = groups.to_vec();
            self
        }

        fn versions(mut self, versions: &[&'static SupportedProtocolVersion]) -> Self {
            self.versions = versions.to_vec();
            self
        }

        fn alpn(mut self, protocols: &[&[u8]]) -> Self {
            self.alpn = protocols.iter().map(|protocol| protocol.to_vec()).collect();
            self
        }

        fn config(self) -> (Arc<ClientConfig>, Arc<Presenting>) {
            let fixture = Fixture::load();
            let provider = Arc::new(self.provider);
            let key = self.key.map(|key| {
                let signing = provider.key_provider.load_private_key(key).unwrap();
                Arc::new(CertifiedKey::new(self.chain, signing))
            });
            let presenting = Arc::new(Presenting {
                key,
                requested: Mutex::new(Vec::new()),
            });
            let mut config = ClientConfig::builder_with_details(provider, clock(CLOCK))
                .with_protocol_versions(&self.versions)
                .unwrap()
                .with_root_certificates(roots(&fixture, "server_ca"))
                .with_client_cert_resolver(Arc::clone(&presenting) as Arc<dyn ResolvesClientCert>);
            config.alpn_protocols = self.alpn;
            (Arc::new(config), presenting)
        }
    }

    /// One connection over loopback: the acceptor's outcome and the
    /// client's.
    async fn connect(
        tls: &AdminTls,
        config: Arc<ClientConfig>,
    ) -> (
        Result<TlsAccepted, Refusal>,
        io::Result<client::TlsStream<TcpStream>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            tls.accept(stream).await
        };
        let client = async {
            let stream = TcpStream::connect(address).await.unwrap();
            TlsConnector::from(config)
                .connect(ServerName::try_from("localhost").unwrap(), stream)
                .await
        };
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(server, client)
        })
        .await
        .expect("the handshake ends")
    }

    /// The accepted connection of `client` (and the client's stream).
    async fn accepted(
        tls: &AdminTls,
        client: Client,
    ) -> (TlsAccepted, client::TlsStream<TcpStream>) {
        let (config, _) = client.config();
        match connect(tls, config).await {
            (Ok(accepted), Ok(stream)) => (accepted, stream),
            (Err(refusal), _) => panic!("refused: {refusal:?}"),
            (Ok(_), Err(error)) => panic!("the client failed: {error}"),
        }
    }

    /// The refusal of `client`'s connection, after checking that the
    /// client reads no byte from it (the server closes it).
    async fn refused(tls: &AdminTls, client: Client) -> Refusal {
        let (config, _) = client.config();
        let (server, client) = connect(tls, config).await;
        let refusal = server.err().expect("the connection is refused");
        if let Ok(mut stream) = client {
            let mut buffer = [0u8; 64];
            let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buffer))
                .await
                .expect("the server closes the connection");
            assert!(!matches!(read, Ok(read) if read > 0), "{read:?}");
        }
        refusal
    }

    fn invalid(error: CertificateError) -> Refusal {
        Refusal::Tls(Error::InvalidCertificate(error))
    }

    /// The canonical identity of the fixture leaf `name`.
    fn identity_of(name: &str) -> String {
        let certificate = certificates(&Fixture::load(), &[name]).remove(0);
        canonical_public_identity(spki_of(&certificate).as_ref()).unwrap()
    }

    fn spki_of(certificate: &CertificateDer<'_>) -> SubjectPublicKeyInfoDer<'static> {
        ParsedCertificate::try_from(certificate)
            .unwrap()
            .subject_public_key_info()
    }

    /// A DER element of `tag` with `contents`.
    fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let length = contents.len();
        if length < 0x80 {
            out.push(u8::try_from(length).unwrap());
        } else {
            let octets: Vec<u8> = length
                .to_be_bytes()
                .into_iter()
                .skip_while(|octet| *octet == 0)
                .collect();
            out.push(0x80 | u8::try_from(octets.len()).unwrap());
            out.extend(octets);
        }
        out.extend_from_slice(contents);
        out
    }

    /// The DER elements of `der`, each as its tag and contents.
    fn elements(mut der: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        while let [tag, first, rest @ ..] = der {
            let (length, rest) = match *first {
                short @ 0..0x80 => (usize::from(short), rest),
                long => {
                    let (octets, rest) = rest.split_at(usize::from(long & 0x7f));
                    let length = octets
                        .iter()
                        .fold(0, |length, octet| length * 256 + usize::from(*octet));
                    (length, rest)
                }
            };
            out.push((*tag, rest[..length].to_vec()));
            der = &rest[length..];
        }
        assert!(der.is_empty());
        out
    }

    fn encode(elements: &[(u8, Vec<u8>)]) -> Vec<u8> {
        elements
            .iter()
            .flat_map(|(tag, contents)| tlv(*tag, contents))
            .collect()
    }

    /// `certificate` with its signature algorithm (in the TBS and outside
    /// it, which must agree) replaced by `algorithm` (an
    /// `AlgorithmIdentifier`'s contents); the signature is unchanged.
    fn with_signature_algorithm(
        certificate: &CertificateDer<'_>,
        algorithm: AlgorithmIdentifier,
    ) -> CertificateDer<'static> {
        let [(0x30, outer)] = &elements(certificate.as_ref())[..] else {
            panic!("a certificate is one SEQUENCE");
        };
        let mut parts = elements(outer);
        let mut tbs = elements(&parts[0].1);
        assert_eq!(tbs[0].0, 0xa0, "a v3 certificate");
        assert_eq!(tbs[2], parts[1], "the TBS's signature algorithm");
        tbs[2] = (0x30, algorithm.as_ref().to_vec());
        parts[0].1 = encode(&tbs);
        parts[1] = (0x30, algorithm.as_ref().to_vec());
        CertificateDer::from(tlv(0x30, &encode(&parts)))
    }

    /// `certificate` with the last octet of its signature changed: a chain
    /// whose issuer did not sign the leaf.
    fn with_bad_signature(certificate: &CertificateDer<'_>) -> CertificateDer<'static> {
        let mut der = certificate.to_vec();
        let last = der.len() - 1;
        der[last] ^= 0x01;
        CertificateDer::from(der)
    }

    /// The listener's provider pins its key exchange groups to the two,
    /// whatever the provider's own defaults are (the order is the
    /// client's to pick: `the_client_order_picks_between_the_two_groups`).
    #[test]
    fn the_provider_pins_its_groups() {
        let groups: Vec<NamedGroup> = provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(groups, KX_GROUPS);
        assert_eq!(KX_GROUPS, [NamedGroup::X25519MLKEM768, NamedGroup::X25519]);
        assert!(
            provider()
                .cipher_suites
                .iter()
                .any(|suite| suite.version() == &version::TLS13)
        );
    }

    /// The chain families are exactly the list, each once, taken from the
    /// provider's table; every family of the table is selected or on the
    /// named refused list; the schemes are the ten of 7.2, in order.
    #[test]
    fn the_verification_algorithms_are_the_list() {
        let selected: Vec<(AlgorithmIdentifier, AlgorithmIdentifier)> = VERIFY_ALGORITHMS
            .all
            .iter()
            .map(|algorithm| (algorithm.public_key_alg_id(), algorithm.signature_alg_id()))
            .collect();
        assert_eq!(selected.len(), CHAIN_ALGORITHMS.len());
        for pair in CHAIN_ALGORITHMS {
            assert_eq!(
                selected.iter().filter(|chosen| **chosen == pair).count(),
                1,
                "{pair:?}"
            );
        }
        let table = aws_lc_rs::default_provider().signature_verification_algorithms;
        for algorithm in table.all {
            let pair = (algorithm.public_key_alg_id(), algorithm.signature_alg_id());
            assert!(
                CHAIN_ALGORITHMS.contains(&pair) != REFUSED_ALGORITHMS.contains(&pair),
                "{algorithm:?} is neither selected nor refused by name"
            );
        }
        for refused in REFUSED_ALGORITHMS {
            assert!(
                table.all.iter().any(|algorithm| (
                    algorithm.public_key_alg_id(),
                    algorithm.signature_alg_id()
                ) == refused),
                "{refused:?} is in the provider's table"
            );
        }
        for (scheme, _) in table.mapping {
            assert!(
                VERIFY_SCHEMES.contains(scheme) != REFUSED_SCHEMES.contains(scheme),
                "{scheme:?} is neither listed nor refused by name"
            );
        }
        assert_eq!(VERIFY_ALGORITHMS.supported_schemes(), VERIFY_SCHEMES);
        assert_eq!(
            provider()
                .signature_verification_algorithms
                .supported_schemes(),
            VERIFY_SCHEMES
        );
        // Each listed scheme verifies with the selected algorithms only.
        for (_, algorithms) in VERIFY_ALGORITHMS.mapping {
            for algorithm in *algorithms {
                assert!(
                    selected
                        .contains(&(algorithm.public_key_alg_id(), algorithm.signature_alg_id()))
                );
            }
        }
        let verifier = server().verifier;
        assert!(verifier.offer_client_auth());
        assert!(verifier.client_auth_mandatory());
        assert!(verifier.root_hint_subjects().is_empty());
        assert_eq!(verifier.supported_verify_schemes(), VERIFY_SCHEMES);
    }

    /// The public accessor of the scenario tests is the list the verifier
    /// hands `rustls`, as wire codes, in its order: all ten, the three RSA
    /// PKCS#1 schemes included, no ML-DSA.
    #[test]
    fn the_scheme_accessor_is_the_verifiers_list() {
        let handed: Vec<u16> = server()
            .verifier
            .supported_verify_schemes()
            .into_iter()
            .map(u16::from)
            .collect();
        assert_eq!(crate::admin_http::verify_scheme_codes_for_tests(), handed);
        assert_eq!(handed.len(), 10);
        for scheme in [
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ] {
            assert!(handed.contains(&u16::from(scheme)), "{scheme:?}");
        }
        for scheme in REFUSED_SCHEMES {
            assert!(!handed.contains(&u16::from(scheme)), "{scheme:?}");
        }
    }

    // Fixed RSA vectors: no RSA key outside 2048 to 8192 bits can be made
    // or used in process (`aws-lc-rs` neither generates nor signs with
    // one), so they were made once with OpenSSL 3.0:
    //
    //   printf 'skyoauth admin listener RSA bound' > message
    //   for bits in 1024 2048 8200; do
    //     openssl genrsa -out key$bits.pem $bits
    //     openssl rsa -in key$bits.pem -RSAPublicKey_out -outform DER \
    //       -out pub$bits.der
    //     openssl dgst -sha256 -sign key$bits.pem -out sig$bits.bin message
    //   done
    //
    // and each `pub*.der` and `sig*.bin` written here in hex. The keys
    // were thrown away.

    /// The message each key signed.
    const RSA_MESSAGE: &[u8] = b"skyoauth admin listener RSA bound";

    /// The `RSAPublicKey` (DER) of the 1024-bit key.
    const RSA_1024_PUBLIC_KEY: &str = "\
        30818902818100c18ef5ed37f1cef0cdf0803188d23aa45e46b6475492e7596bba25e9dfc2289dd6aaf8f1ab\
        f287fa634a969f0b7268d2f727134eb2836dee1fa2ce8869d896956a47428dd8bead6ed678b6df21ccb7e590\
        78f24af58668d3698e93dfb0ef0b8a2095f34ee6383f41cfadae825799e1bc827db917f4b4cbf127dd18cbcd\
        bc8bb70203010001";

    /// The 1024-bit key's PKCS#1 v1.5 SHA-256 signature of [`RSA_MESSAGE`].
    const RSA_1024_SIGNATURE: &str = "\
        77e08b67a070da48fd6c218566866c32da7b56237884432f47539bcb77a6fdb21278361a5bd8c89cc51827fb\
        7139ed801b72b37a91f2c20aa436ef7cd9cb80296cb98f07d8986a4ffb59fca35e3c26df7fd8a2055d52d537\
        b6fd0bbb46a023e9e4fd6c19c56cb0662fc371945e3b2f53b65150dc0a933011f10d19ac0235cf6c";

    /// The `RSAPublicKey` (DER) of the 2048-bit key.
    const RSA_2048_PUBLIC_KEY: &str = "\
        3082010a0282010100cfc73089da789d1bd35e8da41748ebaa7c4b21ee553c2e3bc10cdb0054b0ce02a646c5\
        c56d25b47b7bf7e2918aa108b5d0d7c73bc47a4c8cf076d71dd4cefa8ea2621adf9c0987ff8f6adfdbd697cd\
        ea22964f44d6e5077b968d6401b3aaa3055607858d3e488614004a3a5bd9a0e500e966076da5b7963e6eca48\
        84068112ee40b781459989b124e365c3710f2d7bf864af3d52cb19ddb40d26ed013ce548765b48212f358286\
        97e2fe2ffb2702525bcdcdc849226d70e10955bf223b7369077a7cd36c743ee34f5bcdce26ec5b6a3f93091e\
        ae5f8cd678c02632d7333069beba356bdcd32f550d81e2eeda4c9deeda9e29f1bbdaf5d75beeeaf7134b1f5d\
        7b0203010001";

    /// The 2048-bit key's PKCS#1 v1.5 SHA-256 signature of [`RSA_MESSAGE`].
    const RSA_2048_SIGNATURE: &str = "\
        7467294d3f3e577304d56251285a6a596bee3912922c69fe81822851fe8e073587a6d07a5ac677aa0609191d\
        66d42ef0f2b660fe140c961d47d7f63b0f9be26f8baecc31ba9edcbd607621220803442ee3d0d7fbb82c0b7d\
        52fe047eee586f4d55d2b4221f3a140f5edb72e119cb2f45eb555af1718d6bdd246f02eff3eb67d4dc5a5d2b\
        3881b3ee992cc4a177a2dbb163b8cc93215c6bb7467254756bed0b6d8c692f6e0176eac4ca7ec0704257394a\
        e1d57b1ca9c26f4d5c6d42efc12dfa24f679c2c182e3ba11135f6235112866587d5eeb21a40faa7ffabfffa6\
        196341b25bb887d6c5a3d57a2cb40ad761b6dda913170a9bf0de36709b70f13351792c8e";

    /// The `RSAPublicKey` (DER) of the 8200-bit key.
    const RSA_8200_PUBLIC_KEY: &str = "\
        3082040b0282040200b794571155c11af76859e5be035f340658f3e931f5994d137a8d78de50c5ea1f82585e\
        4b208842ca2a339afd58d3865908b0fb75d3368ccc57f4e8655f5193fbb9a7ead9f773bafe64aa59165c326b\
        664f10e51002776b557a602bf495f906ea992bd75ab6485d33274be016bcd05ae22213155bb4b7efc5c0e7b9\
        8ed1e8cf78ec43f1f66ffd3ca83a48b78577f5a41c10c7b411cc174c4ff1ef878d686efcf9787c932158bd83\
        09f875b62f6994a2a3efb9111ddb4c7726c99165cd2ff66a6ce60a61ffbe11df4e36527cb7ebef6e026e4f74\
        1de055ec5dad082f8776471eb60860785471ec74a657ab9182ec97abdd608eac90a626146329fdeceea2f1a8\
        2cbec4b3ea0f3b4d6046b66d7e155c13d33551ae425bc962323b3887ef8b7b33f477e51a57740261df10a77e\
        252daeacc64c3c831174a79108385670b6a34dab429e002a5d3d999b6c05d4ff77a9fcb16ed1e3690768dd67\
        3c847b667da79d0fc8a41293ed7d6def491d58050421bd6641650008602056c7f39464a0bc211349a4e0d163\
        81669bc5504100317863f71396aa58fcd4dd95a6ace84ef2382668a44b6a548afbb01acdb209ea44188d4170\
        1b74e86638382b313a43b054508266873d5f4892593bb9f61e8b7cfd09a418de058053e603cecc5c6b093367\
        f1410d7e038127585ebd2040592b3e39853323b7addc8ad2a46f6d0b9a4f32422c17e42ae812f2d0fe6729c5\
        2a947e03b5f38772cbb734eb179ef1e7cb074aa279f86ae85d1a64fdba18cb62df6bc5873997959a13ebceaf\
        2026b9602f10321279d9d6ef4f2186ee2f308cd5205e00bb5245d059cf17fab30de1364c332db47949035cb4\
        4525ec6fb869aa22994dba53071214d4a91c53a147760320d4a913fbb62d3616c29b2c7e9312b78967884f7e\
        b4f40683a521969e60e693d439df813cfc489dcec6dd743b2fdfc6a4eef9401842289b64b2b54102e4a884fc\
        206840eb63fd87e0ec2d51282952dc5f8ce5b385d4dc528a618c8e04a4e9ec0cfa16c0cdee4ffed6e7608c66\
        dd55748b448ae8a5a920df087f9219ccdeca4a38ff1c9925225d1e6226bc4b91bf195d36b981d0d5253a209d\
        1004ee1e1d7a885ffeb0146ff402e160a7e495de5ab3a4d8b9167ea7dc9d1ba9e44a9c678ca18b8013b20b1d\
        e003cc9a262c7d3c599a533d0aeae2e2b1878d25db52f0b111dc18d0a9bcf92c95e342723669785151e73fcc\
        671109f133d55b4d7a32b9161213291ae5e663c9586c64b708cbd687b7591bf25f1fca02fd43f91a8d008602\
        9f9de6896a0fda1194c884550f6d5d62f0319aeb557e0901b71813f3d2c6d7ff96f5bd128c82b31ffcbab5c3\
        6c3907e73bbb8b739635ef3bbf8ef0310d73cd725da2324d5dcbc76564cc261c97d5526b73b04eca59adf925\
        535ab189a6c570808efd4330a4d536085f36cf8f3ecf0203010001";

    /// The 8200-bit key's PKCS#1 v1.5 SHA-256 signature of [`RSA_MESSAGE`].
    const RSA_8200_SIGNATURE: &str = "\
        6f3d095934aa86592e95a3d5c6482fbbf08b1b03e8fca9a3ae3149093c1a7ae2ca5db757f95d080cdae8cce7\
        0a11c863b32bf9b55c7d76fedf92983d441828dc1bfcaa1f0732ccad2248b50bb63ce524790df0b3a212b43d\
        1376cc9e723a17f6d1c9c5ea9cbb963d0480a90aabf06de34a9ed5df3d3cd833293f52f9d65537b89aa4780b\
        827eedc6f3b7a75dad9181594f77c7ea0deef990e28ffb8caeabce6a9f30dfe664ca52ada365de099bf658de\
        9895e7d5d95c04f55809c821848e4966e09916bc8a8f68f210082723e57c9210943a949a06c113c319024a17\
        591236080a41fb0fff3871b4c09cfedbdb506d7e980a3f08f67859e9f309ea644a6a76617f57155cf62c0513\
        f2502a169b2d533668c1d84bd595ab4b7a93228806e6954ae585c4e8ecc1c6a8d813331742809ff14fe4d1a1\
        45a5d37056bb7f4a529be371e1dd7a0b119787dfcdc52220d13f6c77341bb0d9b45968f57c4f8b413cb1ecbd\
        132bbcce9a33b15c6eb8700aac22a27b2957acaef9708978804a6bb6dbb0181c42a466c57746fec4f617f164\
        854628604ed04f4656edb1c6b173f45c41cf9dde619ca0cacc929a808774b33b833beb06cc9301ef7e60b5b1\
        5bd4e20959c7d3c881a7854b0dee29113ee9e32543149d14db8d5fa5483527821bf015816734ea0ec333e604\
        82f75ff933824ac0f7a0e1d8a8ac0396fc17a8553e6a25fd26ab25ad66584a076ae26d7c10d71f3f77ff2a3e\
        c38a6408b38294de2c32a54b25c5557437b6c8453df32d4df4b496acae82e3c0522f04098d08f28f3b796bfc\
        1fb7c84705517cdab43150258ffef35d87b07667d085a094f6d08049790cf0d0a65acf9c86f8b89120a39fc1\
        dc87e510cd81c1aa5fe439a90580e92481e6a9d60324f36b98e13d74a39dea53d6a11b366c1eab244fa1a376\
        28cd0fd01f2b3214b610aa977bae8cbb9cec44a2c7e9ae51e01038b3aaa0872b7db0c1fee03fd8028d474bd9\
        f58a907341994c6bf7a4f8fe93157e58bea7b69f7fea31ad6408bd6e1f49e0e44ef7fadc735db4ed13fd60b2\
        f72e2ab9d8899148699ec712b458ab1e90b5a3fce09187bbe9b9c6549b8dd808f946ddee248e1429d40a3f37\
        8359a1c7c6d4f19b5944e469413dfbda9423afff5fe185de7d1120b409a9302d0f5ff884dcef0bc9946e1197\
        d38226817d01f464eadb1792d5e82524b57f202d2c094bbef0f72847f6326d71621c789075869fa2c6fb3833\
        6f18e43d4ba9b8036a7520f53831a6878b3a6e38eb96f25baa34bf78c4cb0bdb6d27bfc82a38dbdd6ee95d27\
        25045ffc1b5c6f8bb9e56fb7b0e8049491d0a4db410f2737c2395f9cb52fece72ce3c935aa265d2d2601f714\
        0b22751e34377adcaf2a9bfc174f553c03978e70d15b1119f5943baac16c37d6f6cef3547ebc39c70337f1bb\
        e095ae6ccfac950ca739b8febf";

    /// The bytes of the lowercase hex `text`.
    fn unhex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// The RSA key size bound is the provider's, not the pin's: the pairs
    /// of [`CHAIN_ALGORITHMS`] name no key size, and an algorithm of the
    /// same identifiers can take other sizes (`aws-lc-rs` has a PKCS#1
    /// SHA-256 verification of 1024 to 8192 bits,
    /// `RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY`). The provider's
    /// table (`rustls`'s `SUPPORTED_SIG_ALGS`) holds `webpki`'s
    /// `RSA_*_2048_8192_*` ones only, and the selection takes those: both
    /// selected PKCS#1 SHA-256 algorithms (the `NULL` and the
    /// absent-parameters form) accept the 2048-bit key's signature and
    /// refuse the 1024-bit and the 8200-bit key's, each a valid PKCS#1
    /// v1.5 SHA-256 signature of the same message (OpenSSL verified them),
    /// and accept the 8192-bit `client_rsa8192` fixture key's signature of
    /// it, made in process, so both ends of the range are pinned. No
    /// mutant of this crate's code moves the bound: a provider whose table
    /// held another size (one capped at 4096 bits included) would fail
    /// this test.
    #[test]
    fn the_rsa_key_size_bound_is_the_providers() {
        let sha256: Vec<&dyn SignatureVerificationAlgorithm> = VERIFY_ALGORITHMS
            .all
            .iter()
            .copied()
            .filter(|algorithm| {
                algorithm.public_key_alg_id() == alg_id::RSA_ENCRYPTION
                    && [alg_id::RSA_PKCS1_SHA256, RSA_PKCS1_SHA256_ABSENT_PARAMS]
                        .contains(&algorithm.signature_alg_id())
            })
            .collect();
        assert_eq!(sha256.len(), 2);
        let (rsa_8192_key, rsa_8192_signature) = rsa_8192_key_and_signature();
        for algorithm in sha256 {
            for (bits, key, signature, accepted) in [
                (1024, RSA_1024_PUBLIC_KEY, RSA_1024_SIGNATURE, false),
                (2048, RSA_2048_PUBLIC_KEY, RSA_2048_SIGNATURE, true),
                (8200, RSA_8200_PUBLIC_KEY, RSA_8200_SIGNATURE, false),
            ] {
                let verified =
                    algorithm.verify_signature(&unhex(key), RSA_MESSAGE, &unhex(signature));
                assert_eq!(verified.is_ok(), accepted, "{bits} bits, {algorithm:?}");
            }
            // The 2048-bit signature is checked, not waved through.
            assert!(
                algorithm
                    .verify_signature(
                        &unhex(RSA_2048_PUBLIC_KEY),
                        b"another message",
                        &unhex(RSA_2048_SIGNATURE)
                    )
                    .is_err()
            );
            // The top of the range: an 8192-bit key's signature is
            // accepted, so a table capped below 8192 bits (at 4096, say)
            // fails here too.
            assert!(
                algorithm
                    .verify_signature(&rsa_8192_key, RSA_MESSAGE, &rsa_8192_signature)
                    .is_ok(),
                "8192 bits, {algorithm:?}"
            );
            assert!(
                algorithm
                    .verify_signature(&rsa_8192_key, b"another message", &rsa_8192_signature)
                    .is_err()
            );
        }
    }

    /// The `client_rsa8192` fixture's public key (the `RSAPublicKey` of its
    /// certificate, as a verification algorithm takes it) and its PKCS#1
    /// v1.5 SHA-256 signature of [`RSA_MESSAGE`], made in process with its
    /// private key by `aws-lc-rs`.
    fn rsa_8192_key_and_signature() -> (Vec<u8>, Vec<u8>) {
        let fixture = Fixture::load();
        let certificate = certificates(&fixture, &["client_rsa8192"]).remove(0);
        let (0x30, spki) = &tbs_fields(&certificate)[6] else {
            panic!("a SubjectPublicKeyInfo is a SEQUENCE");
        };
        let [(0x30, _), (0x03, bits)] = &elements(spki)[..] else {
            panic!("an algorithm and a BIT STRING");
        };
        let [0x00, key @ ..] = &bits[..] else {
            panic!("no unused bits");
        };
        let signing = aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(private_key(&fixture, "client_rsa8192"))
            .unwrap();
        let signer = signing
            .choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
            .expect("an RSA key signs PKCS#1 SHA-256");
        let signature = signer.sign(RSA_MESSAGE).unwrap();
        assert_eq!(signature.len(), 1024, "an 8192-bit signature");
        (key.to_vec(), signature)
    }

    /// An Ed25519 and a P-256 client leaf under a configured bundle are
    /// accepted: TLS 1.3, `http/1.1`, the hybrid group, the leaf's
    /// identity and the one reference whose bundle holds its CA.
    #[tokio::test]
    async fn an_identity_leaf_is_accepted() {
        let tls = server();
        for name in ["client_ed25519", "client_p256"] {
            let (accepted, _client) = accepted(&tls, Client::of(name).groups(&hybrid())).await;
            assert_eq!(accepted.peer().public_identity(), identity_of(name));
            let (_, connection) = accepted.stream.get_ref();
            assert_eq!(
                connection.protocol_version(),
                Some(ProtocolVersion::TLSv1_3)
            );
            assert_eq!(connection.alpn_protocol(), Some(HTTP_1_1));
            assert_eq!(
                connection
                    .negotiated_key_exchange_group()
                    .map(|group| group.name()),
                Some(NamedGroup::X25519MLKEM768)
            );
            let (spki, _) = tls.verified(connection, at(CLOCK)).unwrap();
            let leaf = &certificates(&Fixture::load(), &[name])[0];
            assert_eq!(spki, spki_of(leaf));
            assert_eq!(references_of(&accepted), references(&["ops-a"]));
        }
    }

    /// A client that offers `h2` before `http/1.1` gets `http/1.1`.
    #[tokio::test]
    async fn http_1_1_is_chosen_among_the_offered_protocols() {
        let client = Client::of("client_p256").alpn(&[b"h2", HTTP_1_1]);
        let (accepted, _client) = accepted(&server(), client).await;
        let (_, connection) = accepted.stream.get_ref();
        assert_eq!(connection.alpn_protocol(), Some(HTTP_1_1));
    }

    /// The set of references holds every reference whose bundle verifies
    /// the chain (Q13), here the same CA under two references (which the
    /// configuration refuses; `the_cross_certified_chain_carries_both_references`
    /// is the configuration's way to it).
    #[tokio::test]
    async fn the_references_are_every_bundle_that_verifies() {
        let tls = server_with(
            &[
                ("ops-a", "client_ca"),
                ("ops-b", "unrelated_ca"),
                ("ops-c", "client_ca"),
            ],
            CLOCK,
        );
        let (accepted, _client) = accepted(&tls, Client::of("client_ed25519")).await;
        assert_eq!(references_of(&accepted), references(&["ops-a", "ops-c"]));
    }

    /// The set of references of the peer `accepted` carries: the one the
    /// acceptor built, which the anchored check reads.
    fn references_of(accepted: &TlsAccepted) -> BTreeSet<String> {
        accepted
            .peer()
            .references()
            .expect("the acceptor's peer is checked")
            .clone()
    }

    /// The identity and the set of references of the peer of the
    /// connection of `client` to `tls`, which must accept it.
    async fn peer_and_references(tls: &AdminTls, client: Client) -> (String, BTreeSet<String>) {
        let (accepted, _client) = accepted(tls, client).await;
        (
            accepted.peer().public_identity().to_owned(),
            references_of(&accepted),
        )
    }

    fn references(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// A bundle of two CAs accepts a client of each, under its one
    /// reference; two references, one CA each, give each client its own
    /// reference only (the unrelated CA's client included).
    #[tokio::test]
    async fn a_bundle_of_two_cas_accepts_a_client_of_each() {
        let two = server_of(
            &[
                ("ops-a", &["client_ca", "client_ca_2"]),
                ("ops-b", &["unrelated_ca"]),
            ],
            CLOCK,
        );
        for name in ["client_ed25519", "client_ca2_ed25519"] {
            assert_eq!(
                peer_and_references(&two, Client::of(name)).await,
                (identity_of(name), references(&["ops-a"])),
                "{name}"
            );
        }
        let apart = server_with(
            &[
                ("ops-a", "client_ca"),
                ("ops-b", "unrelated_ca"),
                ("ops-c", "client_ca_2"),
            ],
            CLOCK,
        );
        for (name, reference) in [
            ("client_ed25519", "ops-a"),
            ("client_unrelated_ca", "ops-b"),
            ("client_ca2_ed25519", "ops-c"),
        ] {
            assert_eq!(
                peer_and_references(&apart, Client::of(name)).await,
                (identity_of(name), references(&[reference])),
                "{name}"
            );
        }
        // Without the second CA in the bundle, its client is refused.
        let one = server_with(&[("ops-a", "client_ca")], CLOCK);
        assert_eq!(
            refused(&one, Client::of("client_ca2_ed25519")).await,
            invalid(CertificateError::UnknownIssuer)
        );
    }

    /// The cross-certified chain (Q13): the leaf's CA certified by root A
    /// (`client_cross_ca`) and, with the same subject and key, by root B
    /// (`client_cross_ca_by_b`). With both CA certificates sent, the peer
    /// carries both references, so a credential stored under either one
    /// passes the anchored check (which compares the stored reference with
    /// this set: S7b-4's database tests run it through the acceptor); with
    /// one sent, the reference of its root only; with none, no root.
    #[tokio::test]
    async fn the_cross_certified_chain_carries_both_references() {
        let fixture = Fixture::load();
        let tls = server_with(
            &[
                ("ref-a", "cross_root_a"),
                ("ref-b", "cross_root_b"),
                ("ops-a", "client_ca"),
            ],
            CLOCK,
        );
        let sent = |intermediates: &[&str]| {
            let mut chain = certificates(&fixture, &["client_cross_leaf"]);
            chain.extend(certificates(&fixture, intermediates));
            Client::presenting(chain, private_key(&fixture, "client_cross_leaf"))
        };
        let identity = identity_of("client_cross_leaf");
        for (intermediates, expected) in [
            (
                &["client_cross_ca", "client_cross_ca_by_b"][..],
                &["ref-a", "ref-b"][..],
            ),
            (
                &["client_cross_ca_by_b", "client_cross_ca"],
                &["ref-a", "ref-b"],
            ),
            (&["client_cross_ca"], &["ref-a"]),
            (&["client_cross_ca_by_b"], &["ref-b"]),
        ] {
            assert_eq!(
                peer_and_references(&tls, sent(intermediates)).await,
                (identity.clone(), references(expected)),
                "{intermediates:?}"
            );
        }
        // One root configured: its reference only, whatever is sent.
        let only_b = server_with(&[("ref-b", "cross_root_b")], CLOCK);
        assert_eq!(
            peer_and_references(&only_b, sent(&["client_cross_ca", "client_cross_ca_by_b"])).await,
            (identity, references(&["ref-b"]))
        );
        assert_eq!(
            refused(&only_b, sent(&["client_cross_ca"])).await,
            invalid(CertificateError::UnknownIssuer)
        );
        assert_eq!(
            refused(&tls, sent(&[])).await,
            invalid(CertificateError::UnknownIssuer)
        );
    }

    /// An Ed25519 and a P-256 leaf under the RSA issuer chain and under
    /// the P-384 issuer chain complete the handshake (P2-1 of the review of
    /// PR #362), carry their reference, and see the same CertificateRequest
    /// as under the P-256 CA, as the client's resolver sees it: no CA
    /// names, and the ten schemes the server sent less the three the client
    /// drops ([`TLS13_SCHEMES`]). Each leaf's signature algorithm is
    /// checked first: SHA-256 with RSA under the RSA CA, and ECDSA with
    /// SHA-384 under the P-384 CA, the pairing of `ECDSA_NISTP384_SHA384`.
    /// Mutant "no P-384 with SHA-384" (that entry of [`CHAIN_ALGORITHMS`]
    /// replaced by a second P-384 with SHA-256): the P-384 CA's leaves are
    /// refused, which fails this test.
    #[tokio::test]
    async fn identity_leaves_under_rsa_and_p384_issuers_are_accepted() {
        let fixture = Fixture::load();
        for (ca, signed_with, leaves) in [
            (
                "client_ca_rsa",
                alg_id::RSA_PKCS1_SHA256,
                ["client_rsa_ca_ed25519", "client_rsa_ca_p256"],
            ),
            (
                "client_ca_p384",
                alg_id::ECDSA_SHA384,
                ["client_p384_ca_ed25519", "client_p384_ca_p256"],
            ),
        ] {
            let tls = server_with(&[("ops-a", "client_ca"), ("ops-i", ca)], CLOCK);
            for name in leaves {
                let leaf = certificates(&fixture, &[name]).remove(0);
                assert_eq!(signature_algorithm(&leaf), signed_with.as_ref(), "{name}");
                let (config, presenting) = Client::of(name).config();
                let (server, _client) = connect(&tls, config).await;
                let accepted = match server {
                    Ok(accepted) => accepted,
                    Err(refusal) => panic!("{name} refused: {refusal:?}"),
                };
                assert_eq!(accepted.peer().public_identity(), identity_of(name));
                assert_eq!(references_of(&accepted), references(&["ops-i"]), "{name}");
                assert_eq!(
                    *presenting.requested.lock().unwrap(),
                    vec![(Vec::new(), TLS13_SCHEMES.to_vec())],
                    "{name}"
                );
            }
        }
    }

    /// The peer is built only from a chain that verifies under a
    /// reference at the acceptor's time: the same connection, at a time
    /// its leaf has expired, has no reference and no peer.
    #[tokio::test]
    async fn the_peer_needs_a_reference() {
        let tls = server();
        let (accepted, _client) = accepted(&tls, Client::of("client_ed25519")).await;
        let (_, connection) = accepted.stream.get_ref();
        assert!(tls.peer_of(connection, at(CLOCK)).is_ok());
        let later = at(NOT_AFTER + 1);
        assert_eq!(
            tls.verified(connection, later).err(),
            Some(Refusal::NoReference)
        );
        assert_eq!(
            tls.peer_of(connection, later).err(),
            Some(Refusal::NoReference)
        );
        let unrelated = server_with(&[("ops-b", "unrelated_ca")], CLOCK);
        assert_eq!(
            unrelated.peer_of(connection, at(CLOCK)).err(),
            Some(Refusal::NoReference)
        );
    }

    /// The CertificateRequest names no CA and asks for the schemes of the
    /// approved families: the server sends the ten of [`VERIFY_SCHEMES`]
    /// (the verifier's list, `the_verification_algorithms_are_the_list`),
    /// and the client's resolver sees the seven of them TLS 1.3 allows in a
    /// CertificateVerify ([`TLS13_SCHEMES`]).
    #[tokio::test]
    async fn the_certificate_request_names_no_ca() {
        let (config, presenting) = Client::of("client_ed25519").config();
        let (server, _client) = connect(&server(), config).await;
        assert!(server.is_ok());
        let requested = presenting.requested.lock().unwrap().clone();
        assert_eq!(requested, vec![(Vec::new(), TLS13_SCHEMES.to_vec())]);
        assert_eq!(
            TLS13_SCHEMES.to_vec(),
            VERIFY_SCHEMES
                .iter()
                .copied()
                .filter(|scheme| !matches!(
                    scheme,
                    SignatureScheme::RSA_PKCS1_SHA256
                        | SignatureScheme::RSA_PKCS1_SHA384
                        | SignatureScheme::RSA_PKCS1_SHA512
                ))
                .collect::<Vec<_>>()
        );
    }

    /// Each connection is a full handshake: no ticket is issued, so a
    /// client's second connection is not resumed.
    #[tokio::test]
    async fn no_session_is_resumed() {
        let tls = server();
        let (config, _) = Client::of("client_p256").config();
        for _ in 0..2 {
            let (server, client) = connect(&tls, Arc::clone(&config)).await;
            let Ok(accepted) = server else {
                panic!("refused");
            };
            let mut client = client.unwrap();
            let (_, connection) = accepted.stream.get_ref();
            assert_eq!(connection.handshake_kind(), Some(HandshakeKind::Full));
            // The client reads what the server sent after the handshake:
            // nothing (no ticket) until the server closes.
            drop(accepted);
            let mut buffer = Vec::new();
            let _ = client.read_to_end(&mut buffer).await;
            assert!(buffer.is_empty());
        }
    }

    /// The client's order picks between the two groups: a hybrid-first
    /// client (the audit sink's order) negotiates X25519MLKEM768, a
    /// classical-first client (X25519 offered first, as `aws-lc-rs`'s
    /// default order does) negotiates X25519 and is not refused; a group
    /// outside the two is skipped, and a client offering neither is
    /// refused.
    #[tokio::test]
    async fn the_client_order_picks_between_the_two_groups() {
        let tls = server();
        let negotiated = |accepted: &TlsAccepted| {
            let (_, connection) = accepted.stream.get_ref();
            (
                connection
                    .negotiated_key_exchange_group()
                    .map(|group| group.name()),
                connection.handshake_kind(),
            )
        };
        let mut audit_sink_order = aws_lc_rs::default_provider().kx_groups;
        audit_sink_order.retain(|group| group.name() != NamedGroup::X25519MLKEM768);
        audit_sink_order.insert(0, aws_lc_rs::kx_group::X25519MLKEM768);
        // The provider's own order with the hybrid group last: what a
        // client got from `default_provider()` before the service's
        // `prefer-post-quantum` feature moved the hybrid group first (the
        // feature changes that default, so it is built here, not read).
        let mut hybrid_last = aws_lc_rs::default_provider().kx_groups;
        hybrid_last.retain(|group| group.name() != NamedGroup::X25519MLKEM768);
        hybrid_last.push(aws_lc_rs::kx_group::X25519MLKEM768);
        for (groups, expected) in [
            // Hybrid first.
            (
                audit_sink_order,
                (Some(NamedGroup::X25519MLKEM768), Some(HandshakeKind::Full)),
            ),
            (
                hybrid().to_vec(),
                (Some(NamedGroup::X25519MLKEM768), Some(HandshakeKind::Full)),
            ),
            // Classical first.
            (
                hybrid_last,
                (Some(NamedGroup::X25519), Some(HandshakeKind::Full)),
            ),
            (
                vec![
                    aws_lc_rs::kx_group::X25519,
                    aws_lc_rs::kx_group::X25519MLKEM768,
                ],
                (Some(NamedGroup::X25519), Some(HandshakeKind::Full)),
            ),
            (
                vec![aws_lc_rs::kx_group::X25519],
                (Some(NamedGroup::X25519), Some(HandshakeKind::Full)),
            ),
            (
                vec![aws_lc_rs::kx_group::SECP256R1, aws_lc_rs::kx_group::X25519],
                (
                    Some(NamedGroup::X25519),
                    Some(HandshakeKind::FullWithHelloRetryRequest),
                ),
            ),
            (
                vec![
                    aws_lc_rs::kx_group::SECP256R1,
                    aws_lc_rs::kx_group::X25519MLKEM768,
                ],
                (
                    Some(NamedGroup::X25519MLKEM768),
                    Some(HandshakeKind::FullWithHelloRetryRequest),
                ),
            ),
        ] {
            let (accepted, _client) =
                accepted(&tls, Client::of("client_ed25519").groups(&groups)).await;
            assert_eq!(negotiated(&accepted), expected, "{groups:?}");
        }
        let client = Client::of("client_ed25519").groups(&[
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ]);
        assert_eq!(
            refused(&tls, client).await,
            Refusal::Tls(Error::PeerIncompatible(
                PeerIncompatible::NoKxGroupsInCommon
            ))
        );
    }

    /// The groups of a client that prefers the hybrid group.
    fn hybrid() -> [&'static dyn SupportedKxGroup; 2] {
        [
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
        ]
    }

    /// Each refusal, with its exact error; the client reads no byte.
    #[tokio::test]
    async fn the_refusals_are_exact() {
        let tls = server();
        let fixture = Fixture::load();
        let leaf = |name: &str| certificates(&fixture, &[name]).remove(0);
        let ed25519 = leaf("client_ed25519");
        let ed25519_key = || private_key(&fixture, "client_ed25519");

        // No client certificate.
        assert_eq!(
            refused(&tls, Client::anonymous()).await,
            Refusal::Tls(Error::NoCertificatesPresented)
        );
        // A client under a CA in no configured bundle: `client_unrelated_ca`
        // where only the client CA is configured, and `client_ed25519`
        // where only the unrelated CA is.
        let only_client_ca = server_with(&[("ops-a", "client_ca")], CLOCK);
        assert_eq!(
            refused(&only_client_ca, Client::of("client_unrelated_ca")).await,
            invalid(CertificateError::UnknownIssuer)
        );
        let only_unrelated = server_with(&[("ops-b", "unrelated_ca")], CLOCK);
        assert_eq!(
            refused(&only_unrelated, Client::of("client_ed25519")).await,
            invalid(CertificateError::UnknownIssuer)
        );
        // A wrong chain: the leaf's signature is not its issuer's.
        assert_eq!(
            refused(
                &tls,
                Client::presenting(vec![with_bad_signature(&ed25519)], ed25519_key())
            )
            .await,
            invalid(CertificateError::BadSignature)
        );
        // A wrong chain: an unrelated CA's certificate after the leaf
        // changes nothing (the path is the bundle's).
        let (accepted, _client) = accepted(
            &tls,
            Client::presenting(vec![ed25519.clone(), leaf("unrelated_ca")], ed25519_key()),
        )
        .await;
        assert_eq!(
            accepted.peer().public_identity(),
            identity_of("client_ed25519")
        );
        // A server leaf presented as a client's (serverAuth only).
        let as_server = server_with(&[("ops-s", "server_ca")], CLOCK);
        assert_eq!(
            refused(&as_server, Client::of("server_localhost")).await,
            invalid(CertificateError::InvalidPurposeContext {
                required: ExtendedKeyPurpose::ClientAuth,
                presented: vec![ExtendedKeyPurpose::ServerAuth],
            })
        );
        // Expired at the acceptor's time: `client_expired` at the fixture's
        // clock (its CA in a configured bundle), and a good leaf at a
        // clock past its `notAfter`; not yet valid, by the clock too.
        assert_eq!(
            refused(&tls, Client::of("client_expired")).await,
            invalid(CertificateError::ExpiredContext {
                time: at(CLOCK),
                not_after: at(EXPIRED_NOT_AFTER),
            })
        );
        let expired = server_with(&[("ops-a", "client_ca")], NOT_AFTER + 1);
        assert_eq!(
            refused(&expired, Client::of("client_ed25519")).await,
            invalid(CertificateError::ExpiredContext {
                time: at(NOT_AFTER + 1),
                not_after: at(NOT_AFTER),
            })
        );
        let early = server_with(&[("ops-a", "client_ca")], NOT_BEFORE - 1);
        assert_eq!(
            refused(&early, Client::of("client_p256")).await,
            invalid(CertificateError::NotValidYetContext {
                time: at(NOT_BEFORE - 1),
                not_before: at(NOT_BEFORE),
            })
        );
        // A chain signature outside the families (ML-DSA-44).
        assert_eq!(
            refused(
                &tls,
                Client::presenting(
                    vec![with_signature_algorithm(&ed25519, alg_id::ML_DSA_44)],
                    ed25519_key(),
                )
            )
            .await,
            invalid(CertificateError::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: alg_id::ML_DSA_44.as_ref().to_vec(),
                supported_algorithms: VERIFY_ALGORITHMS
                    .all
                    .iter()
                    .map(|algorithm| algorithm.signature_alg_id())
                    .collect(),
            })
        );
        // A leaf key outside the identity keys, its chain good.
        for name in [
            "client_p384",
            "client_rsa2048",
            "client_rsa8192",
            "client_p521",
        ] {
            assert_eq!(
                refused(&tls, Client::of(name)).await,
                invalid(CertificateError::ApplicationVerificationFailure),
                "{name}"
            );
        }
        // A key that does not match the leaf: the CertificateVerify.
        assert_eq!(
            refused(&tls, Client::of("client_ed25519_mismatched_key")).await,
            invalid(CertificateError::BadSignature)
        );
        // TLS 1.2 only.
        assert_eq!(
            refused(
                &tls,
                Client::of("client_ed25519").versions(&[&version::TLS12])
            )
            .await,
            Refusal::Tls(Error::PeerIncompatible(
                PeerIncompatible::Tls12NotOfferedOrEnabled
            ))
        );
        // No ALPN protocol in common, and none offered.
        assert_eq!(
            refused(&tls, Client::of("client_ed25519").alpn(&[b"h2"])).await,
            Refusal::Tls(Error::NoApplicationProtocol)
        );
        assert_eq!(
            refused(&tls, Client::of("client_ed25519").alpn(&[])).await,
            Refusal::NotHttp11
        );
    }

    /// A real ML-DSA-65 CA signature on a client's chain is refused: the
    /// committed `client_ed25519_mldsa_ca` (an Ed25519 leaf, an identity
    /// key) under `client_ca_mldsa65`, which `aws-lc-rs`'s default
    /// provider's verifier accepts at the fixture's clock (the positive
    /// control: the refusal is the narrowed table's, not a damaged
    /// fixture), is refused by the listener's verifier and in the
    /// handshake with the ML-DSA-65 identifier. The re-encoded ML-DSA-44
    /// case of [`the_refusals_are_exact`] stays: it covers a second
    /// identifier without a fixture.
    #[tokio::test]
    async fn a_real_ml_dsa_ca_signature_is_refused() {
        let fixture = Fixture::load();
        let leaf = certificates(&fixture, &["client_ed25519_mldsa_ca"]).remove(0);
        assert_eq!(signature_algorithm(&leaf), alg_id::ML_DSA_65.as_ref());
        let mldsa_ca = roots(&fixture, "client_ca_mldsa65");

        // The positive control: the default provider's verifier.
        let default = WebPkiClientVerifier::builder_with_provider(
            Arc::new(mldsa_ca.clone()),
            Arc::new(aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
        default
            .verify_client_cert(&leaf, &[], at(CLOCK))
            .expect("the default provider verifies the ML-DSA-65 signature");

        let refusal = CertificateError::UnsupportedSignatureAlgorithmContext {
            signature_algorithm_id: alg_id::ML_DSA_65.as_ref().to_vec(),
            supported_algorithms: VERIFY_ALGORITHMS
                .all
                .iter()
                .map(|algorithm| algorithm.signature_alg_id())
                .collect(),
        };
        // The listener's verifier, called directly.
        let verifier = AdminClientVerifier::new([("ops-m", &mldsa_ca)], &provider());
        assert_eq!(
            verifier.verify_client_cert(&leaf, &[], at(CLOCK)).err(),
            Some(Error::InvalidCertificate(refusal.clone()))
        );
        // The handshake.
        let tls = server_with(&[("ops-m", "client_ca_mldsa65")], CLOCK);
        assert_eq!(
            refused(&tls, Client::of("client_ed25519_mldsa_ca")).await,
            invalid(refusal)
        );
    }

    /// An inner verifier of the tests: counts its calls and accepts every
    /// chain.
    #[derive(Debug, Default)]
    struct Counting {
        calls: AtomicUsize,
    }

    impl ClientCertVerifier for Counting {
        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            &[]
        }

        fn verify_client_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _now: UnixTime,
        ) -> Result<ClientCertVerified, Error> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(ClientCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            VERIFY_SCHEMES.to_vec()
        }
    }

    /// The fields of `certificate`'s TBS, each as its tag and contents
    /// (version, serial, signature algorithm, issuer, validity, subject,
    /// key, extensions).
    fn tbs_fields(certificate: &CertificateDer<'_>) -> Vec<(u8, Vec<u8>)> {
        let [(0x30, outer)] = &elements(certificate.as_ref())[..] else {
            panic!("a certificate is one SEQUENCE");
        };
        let parts = elements(outer);
        let tbs = elements(&parts[0].1);
        assert_eq!(tbs[0].0, 0xa0, "a v3 certificate");
        tbs
    }

    /// The contents of `certificate`'s outer signature algorithm (the one
    /// its signature is verified with).
    fn signature_algorithm(certificate: &CertificateDer<'_>) -> Vec<u8> {
        let [(0x30, outer)] = &elements(certificate.as_ref())[..] else {
            panic!("a certificate is one SEQUENCE");
        };
        let parts = elements(outer);
        assert_eq!(parts[1].0, 0x30, "an AlgorithmIdentifier");
        parts[1].1.clone()
    }

    /// `template` with its issuer, subject and key replaced by those
    /// fields of other certificates; the signature is unchanged, so it no
    /// longer verifies under any key.
    fn crafted(
        template: &CertificateDer<'_>,
        issuer: &(u8, Vec<u8>),
        subject: &(u8, Vec<u8>),
        key: &(u8, Vec<u8>),
    ) -> CertificateDer<'static> {
        let [(0x30, outer)] = &elements(template.as_ref())[..] else {
            panic!("a certificate is one SEQUENCE");
        };
        let mut parts = elements(outer);
        let mut tbs = tbs_fields(template);
        tbs[3] = issuer.clone();
        tbs[5] = subject.clone();
        tbs[6] = key.clone();
        parts[0].1 = encode(&tbs);
        CertificateDer::from(tlv(0x30, &encode(&parts)))
    }

    /// A chain of more than [`MAX_INTERMEDIATES`] intermediates is refused
    /// before any bundle's verifier is called, with its own refusal and
    /// one DEBUG line of its own class; a chain at the cap is verified.
    /// Copies of the client CA's certificate make the chain: under the
    /// client CA's bundle the leaf verifies whatever follows it, so only
    /// the cap refuses it. The cap is written here as numbers (3 taken, 4
    /// refused), not as [`MAX_INTERMEDIATES`], so a change of the constant
    /// fails this test. Mutant "the cap removed" (the length check of
    /// `verify_client_cert` deleted): the counting verifier is called and
    /// the chain of 4 intermediates is accepted, which fails this test.
    /// Mutant "the cap back at 4" (`MAX_INTERMEDIATES = 4`): the same.
    #[tokio::test]
    async fn a_chain_over_the_cap_is_refused_before_any_bundle() {
        let fixture = Fixture::load();
        let leaf = certificates(&fixture, &["client_ed25519"]).remove(0);
        let ca = certificates(&fixture, &["client_ca"]).remove(0);
        let chain = |intermediates: usize| {
            let mut chain = vec![leaf.clone()];
            chain.extend(std::iter::repeat_n(ca.clone(), intermediates));
            chain
        };

        // The verifier: at the cap, one bundle is asked; over it, none.
        let counting = Arc::new(Counting::default());
        let verifier = AdminClientVerifier {
            inner: vec![InnerVerifier {
                reference: "ops-a".to_owned(),
                verifier: Arc::clone(&counting) as Arc<dyn ClientCertVerifier>,
            }],
        };
        let at_cap = chain(3);
        assert!(
            verifier
                .verify_client_cert(&leaf, &at_cap[1..], at(CLOCK))
                .is_ok()
        );
        assert_eq!(counting.calls.load(Ordering::SeqCst), 1);
        let over = chain(4);
        let error = verifier
            .verify_client_cert(&leaf, &over[1..], at(CLOCK))
            .expect_err("refused");
        assert!(ChainTooLong::is(&error), "{error:?}");
        assert!(!is_budget(&error));
        assert_eq!(counting.calls.load(Ordering::SeqCst), 1, "no bundle tried");

        // The acceptor: 4 intermediates refused with their own refusal, 3
        // accepted under the reference.
        let tls = server();
        let key = || private_key(&fixture, "client_ed25519");
        assert_eq!(
            refused(&tls, Client::presenting(over.clone(), key())).await,
            Refusal::ChainTooLong
        );
        assert_eq!(
            peer_and_references(&tls, Client::presenting(at_cap, key())).await,
            (identity_of("client_ed25519"), references(&["ops-a"]))
        );

        // The serve loop's handshake logs it once, with its class.
        let capture = crate::audit_sink::test_logs::Capture::start();
        let (config, _) = Client::presenting(over, key()).config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let handshake = tls.handshake();
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            handshake(stream).await
        };
        let client = async {
            let stream = TcpStream::connect(address).await.unwrap();
            let _ = TlsConnector::from(config)
                .connect(ServerName::try_from("localhost").unwrap(), stream)
                .await;
        };
        let (accepted, ()) = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(server, client)
        })
        .await
        .expect("the handshake ends");
        assert!(accepted.is_none());
        let logs = capture.logs();
        let lines: Vec<&str> = logs
            .lines()
            .filter(|line| line.contains("handshake"))
            .collect();
        assert_eq!(lines.len(), 1, "{logs}");
        assert!(lines[0].contains("DEBUG"), "{logs}");
        assert!(
            lines[0].contains(
                "an admin TLS handshake was refused class=\"client chain over the intermediate cap\""
            ),
            "{logs}"
        );
    }

    /// A chain and a bundle on which `webpki` runs out of its budget: the
    /// leaf `client_ed25519`, 3 intermediates (the cap) named as the
    /// client CA (issuer and subject), each with another key, made from
    /// `cross_root_a` (pathlen 1), and 12 anchors named as the client CA
    /// with other keys, so every partial path ends at 12 anchors whose
    /// signature checks fail, and the path build passes `webpki`'s 100
    /// signature checks (10 paths of at most 2 intermediates, 1 + 3 + 3·2,
    /// 12 checks each, 120). The client CA's bundle verifies the leaf
    /// directly.
    fn over_budget(
        fixture: &Fixture,
    ) -> (
        CertificateDer<'static>,
        Vec<CertificateDer<'static>>,
        RootCertStore,
    ) {
        let fields = |name: &str| tbs_fields(&certificates(fixture, &[name]).remove(0));
        let client_ca = fields("client_ca");
        let name = &client_ca[5];
        let key_of = |name: &str| fields(name)[6].clone();
        let template = certificates(fixture, &["cross_root_a"]).remove(0);
        let intermediates: Vec<CertificateDer<'static>> =
            ["client_ca_p384", "client_ca_rsa", "client_rsa2048"]
                .iter()
                .map(|other| crafted(&template, name, name, &key_of(other)))
                .collect();
        let anchor_template = certificates(fixture, &["client_ca_2"]).remove(0);
        let mut anchors = RootCertStore::empty();
        let (added, ignored) = anchors.add_parsable_certificates(
            [
                "client_ca_2",
                "unrelated_ca",
                "server_ca",
                "cross_root_a",
                "cross_root_b",
                "client_cross_ca",
                "client_p256",
                "server_localhost",
                "server_sentinel",
                "server_unrelated_ca",
                "client_rsa_ca_p256",
                "client_p384_ca_p256",
            ]
            .iter()
            .map(|other| crafted(&anchor_template, name, name, &key_of(other))),
        );
        assert_eq!((added, ignored), (12, 0));
        assert!(intermediates.len() <= MAX_INTERMEDIATES, "within the cap");
        let leaf = certificates(fixture, &["client_ed25519"]).remove(0);
        (leaf, intermediates, anchors)
    }

    /// The `webpki` error text of a budget error.
    fn budget(error: &Error) -> String {
        match error {
            Error::InvalidCertificate(CertificateError::Other(other)) => other.to_string(),
            other => panic!("not a budget error: {other:?}"),
        }
    }

    /// A `webpki` budget error ends the bundle loop: the next bundle is
    /// not tried. The chain and the first bundle are [`over_budget`]'s;
    /// the second bundle, the client CA, verifies the leaf directly. This
    /// also pins the text `rustls` gives a real budget error
    /// ([`BUDGET_ERRORS`]). Mutant "the loop goes on after a budget error"
    /// (the `is_budget` arm of `verify_chain` deleted): the second bundle
    /// accepts the chain, which fails this test.
    #[test]
    fn a_budget_error_ends_the_bundle_loop() {
        let fixture = Fixture::load();
        let (leaf, intermediates, anchors) = over_budget(&fixture);
        let provider = provider();
        let one = AdminClientVerifier::new([("ops-x", &anchors)], &provider);
        let error = one
            .verify_chain(&leaf, &intermediates, at(CLOCK))
            .expect_err("refused");
        assert!(is_budget(&error), "{error:?}");
        assert_eq!(budget(&error), "MaximumSignatureChecksExceeded");

        let client_ca = roots(&fixture, "client_ca");
        let two = AdminClientVerifier::new([("ops-x", &anchors), ("ops-a", &client_ca)], &provider);
        let error = two
            .verify_chain(&leaf, &intermediates, at(CLOCK))
            .expect_err("the loop ends at the budget error");
        assert_eq!(budget(&error), "MaximumSignatureChecksExceeded");
        // The second bundle alone accepts the same chain.
        let alone = AdminClientVerifier::new([("ops-a", &client_ca)], &provider);
        assert!(alone.verify_chain(&leaf, &intermediates, at(CLOCK)).is_ok());
    }

    /// The bundles' order does not change the outcome of a chain that
    /// runs one bundle out of its budget while another accepts it: the
    /// handshake's pass stops at the budget error when that bundle comes
    /// first and accepts at the other one when it comes second, and the
    /// collection of the references after the handshake stops at the
    /// budget error in both orders, so the acceptor refuses the chain in
    /// both, with [`Refusal::OverBudget`]. Mutant "the references go on
    /// after a budget error" (the `is_budget` arm of `references`
    /// deleted): in the order (client CA, budget bundle) the references
    /// are `ops-a` and the connection is accepted, which fails this test.
    #[tokio::test]
    async fn a_budget_error_refuses_the_chain_in_either_order() {
        let fixture = Fixture::load();
        let (leaf, intermediates, anchors) = over_budget(&fixture);
        let client_ca = roots(&fixture, "client_ca");
        let provider = provider();
        let orders = [
            [("ops-x", &anchors), ("ops-a", &client_ca)],
            [("ops-a", &client_ca), ("ops-x", &anchors)],
        ];

        // The verifier: the handshake's pass depends on the order, the
        // references' pass does not.
        let [first, second] = orders.map(|order| AdminClientVerifier::new(order, &provider));
        let error = first
            .verify_chain(&leaf, &intermediates, at(CLOCK))
            .expect_err("the budget bundle first");
        assert_eq!(budget(&error), "MaximumSignatureChecksExceeded");
        assert!(
            second
                .verify_chain(&leaf, &intermediates, at(CLOCK))
                .is_ok(),
            "the client CA first accepts"
        );
        for verifier in [&first, &second] {
            let error = verifier
                .references(&leaf, &intermediates, at(CLOCK))
                .expect_err("the references stop at the budget error");
            assert_eq!(budget(&error), "MaximumSignatureChecksExceeded");
            assert_eq!(Refusal::of_tls(&error), Refusal::OverBudget);
        }

        // The acceptor: refused in both orders, with the same refusal.
        let mut chain = vec![leaf];
        chain.extend(intermediates);
        for order in orders {
            let tls = AdminTls::build(
                &certificates(&fixture, &["server_localhost", "server_ca"]),
                &private_key(&fixture, "server_localhost"),
                order,
                clock(CLOCK),
            )
            .unwrap_or_else(|error| panic!("{error}"));
            let client = Client::presenting(chain.clone(), private_key(&fixture, "client_ed25519"));
            assert_eq!(
                refused(&tls, client).await,
                Refusal::OverBudget,
                "{:?}",
                order.map(|(reference, _)| reference)
            );
        }
        assert_eq!(
            Refusal::OverBudget.class(),
            "client chain over the path-building budget"
        );
    }

    /// The leaf rule is the verifier's own: each non-identity leaf under
    /// the client CA is refused by `verify_client_cert` itself, called
    /// directly (the handshake refuses them in the CertificateVerify too,
    /// so a handshake test alone would not see the rule removed), the
    /// three ML-DSA leaves included (their chain is the client CA's
    /// ECDSA signature); the identity leaves pass. Mutant "the leaf rule
    /// removed" (the `canonical_public_identity_with_algorithm` check of
    /// `verify_client_cert` deleted): the seven are accepted, which fails
    /// this test.
    #[test]
    fn the_leaf_rule_is_the_verifiers_own() {
        let verifier = server().verifier;
        let fixture = Fixture::load();
        for name in [
            "client_p384",
            "client_rsa2048",
            "client_p521",
            "client_rsa8192",
            "client_mldsa44",
            "client_mldsa65",
            "client_mldsa87",
        ] {
            let leaf = certificates(&fixture, &[name]).remove(0);
            assert_eq!(
                verifier.verify_client_cert(&leaf, &[], at(CLOCK)).err(),
                Some(Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure
                )),
                "{name}"
            );
        }
        for name in ["client_ed25519", "client_p256"] {
            let leaf = certificates(&fixture, &[name]).remove(0);
            assert!(
                verifier.verify_client_cert(&leaf, &[], at(CLOCK)).is_ok(),
                "{name}"
            );
        }
    }

    /// The acceptor's set of references is computed at the acceptor's
    /// clock, not the system's: at 2026-01-15, `client_expired` (valid
    /// 2026-01-01 to 2026-02-01) is accepted, its peer carrying its
    /// reference. Mutant "the system clock" (`UnixTime::now()` for the
    /// clock in `AdminTls::accept`): no reference at today's date, the
    /// connection refused with `NoReference`, which fails this test.
    #[tokio::test]
    async fn the_acceptor_reads_its_own_clock() {
        let tls = server_with(&[("ops-a", "client_ca")], 1_768_435_200);
        assert_eq!(
            peer_and_references(&tls, Client::of("client_expired")).await,
            (identity_of("client_expired"), references(&["ops-a"]))
        );
    }

    /// The refusal kept is the first that is not `UnknownIssuer`, whatever
    /// the bundles' order: the unrelated CA's bundle first (`UnknownIssuer`),
    /// then the client CA's, under which a leaf its issuer did not sign is
    /// `BadSignature`. Mutant "the first error wins" (the loop keeps the
    /// first refusal of any kind): `UnknownIssuer`, which fails this test.
    #[tokio::test]
    async fn a_refusal_past_an_unknown_issuer_is_kept() {
        let fixture = Fixture::load();
        let tls = server_with(&[("ops-b", "unrelated_ca"), ("ops-a", "client_ca")], CLOCK);
        let leaf = certificates(&fixture, &["client_ed25519"]).remove(0);
        assert_eq!(
            refused(
                &tls,
                Client::presenting(
                    vec![with_bad_signature(&leaf)],
                    private_key(&fixture, "client_ed25519")
                )
            )
            .await,
            invalid(CertificateError::BadSignature)
        );
    }

    /// A refused handshake's error, as `tokio-rustls` gives it, keeps
    /// `rustls`'s error; another one keeps its kind.
    #[test]
    fn a_refusal_keeps_its_error() {
        let tls = io::Error::new(io::ErrorKind::InvalidData, Error::NoApplicationProtocol);
        assert_eq!(
            Refusal::of(&tls),
            Refusal::Tls(Error::NoApplicationProtocol)
        );
        let reset = io::Error::from(io::ErrorKind::ConnectionReset);
        assert_eq!(
            Refusal::of(&reset),
            Refusal::Io(io::ErrorKind::ConnectionReset)
        );
    }

    /// A TLS 1.2 signature is never verified, and a TLS 1.3 signature of
    /// a scheme outside the identity keys' is refused before it is
    /// checked.
    #[test]
    fn the_handshake_signature_schemes_are_the_identity_keys() {
        let verifier = server().verifier;
        let leaf = certificates(&Fixture::load(), &["client_p384"]).remove(0);
        let dss = |scheme: SignatureScheme| {
            // Made from the wire only (`rustls`'s `Codec`): the scheme,
            // then a two-octet length and the signature.
            let [high, low] = u16::from(scheme).to_be_bytes();
            let bytes = [high, low, 0, 1, 0];
            DigitallySignedStruct::read_bytes(&bytes).unwrap()
        };
        assert_eq!(
            verifier
                .verify_tls12_signature(b"message", &leaf, &dss(SignatureScheme::ED25519))
                .err(),
            Some(Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
        );
        for scheme in [
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::ML_DSA_44,
        ] {
            assert_eq!(
                verifier
                    .verify_tls13_signature(b"message", &leaf, &dss(scheme))
                    .err(),
                Some(Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure
                )),
                "{scheme:?}"
            );
        }
        // An identity scheme is delegated: a P-256 leaf and a signature
        // that does not verify.
        let p256 = certificates(&Fixture::load(), &["client_p256"]).remove(0);
        assert_eq!(
            verifier
                .verify_tls13_signature(
                    b"message",
                    &p256,
                    &dss(SignatureScheme::ECDSA_NISTP256_SHA256)
                )
                .err(),
            Some(Error::InvalidCertificate(CertificateError::BadSignature))
        );
    }

    /// A server key that does not match its chain's first certificate is
    /// refused when the `ServerConfig` is built; the P-521 server leaf and
    /// its key build.
    #[test]
    fn the_server_key_matches_its_chain() {
        let fixture = Fixture::load();
        let store = roots(&fixture, "client_ca");
        let build = |chain: &[&str], key: &str| {
            AdminTls::build(
                &certificates(&fixture, chain),
                &private_key(&fixture, key),
                [("ops-a", &store)],
                clock(CLOCK),
            )
            .err()
        };
        assert_eq!(
            build(&["server_localhost", "server_ca"], "server_localhost"),
            None
        );
        assert_eq!(
            build(
                &["server_localhost_p521", "server_ca"],
                "server_localhost_p521"
            ),
            None
        );
        for (chain, key) in [
            ("server_localhost", "client_p256"),
            ("server_localhost", "server_localhost_p521"),
            ("server_localhost_ed25519", "client_ed25519"),
            ("server_localhost_p521", "server_localhost"),
            ("server_localhost_rsa8192", "client_rsa8192"),
            ("server_localhost", "server_localhost_rsa8192"),
        ] {
            assert_eq!(
                build(&[chain, "server_ca"], key),
                Some(ListenerConfigError::ServerKeyMismatch),
                "{chain} {key}"
            );
        }
    }

    /// An RSA server key at the 8192-bit bound loads with the listener's
    /// provider and serves: a client verifies its chain and its
    /// CertificateVerify, and is accepted.
    #[tokio::test]
    async fn an_rsa_8192_server_key_serves() {
        let fixture = Fixture::load();
        let store = roots(&fixture, "client_ca");
        let tls = AdminTls::build(
            &certificates(&fixture, &["server_localhost_rsa8192", "server_ca"]),
            &private_key(&fixture, "server_localhost_rsa8192"),
            [("ops-a", &store)],
            clock(CLOCK),
        )
        .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            peer_and_references(&tls, Client::of("client_p256")).await,
            (identity_of("client_p256"), references(&["ops-a"]))
        );
    }

    /// The configuration of the `ServerConfig`: TLS 1.3 only, `http/1.1`,
    /// no session storage, tickets or early data.
    #[test]
    fn the_server_config_is_narrow() {
        let tls = server();
        let config = tls.acceptor.config();
        assert_eq!(config.alpn_protocols, vec![HTTP_1_1.to_vec()]);
        assert_eq!(config.send_tls13_tickets, 0);
        assert_eq!(config.max_early_data_size, 0);
        assert!(!config.session_storage.can_cache());
        assert!(!config.ticketer.enabled());
        // No certificate decompression (RFC 8879): empty only because no
        // crate of the build enables `rustls`'s `brotli` or `zlib`
        // feature, which would fill the default; pinned so that one that
        // does is seen here.
        assert!(config.cert_decompressors.is_empty());
    }

    /// One request over TLS through the serve loop, with
    /// [`AdminTls::handshake`]: the response's status and body.
    async fn request(address: SocketAddr, client: Client) -> (u16, String) {
        let (config, _) = client.config();
        let stream = TcpStream::connect(address).await.unwrap();
        let mut stream = TlsConnector::from(config)
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
            .unwrap();
        stream
            .write_all(
                format!("GET {OPERATORS} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut received = Vec::new();
        let mut buffer = [0u8; 4096];
        let answer = loop {
            let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buffer))
                .await
                .expect("an answer")
                .unwrap();
            received.extend_from_slice(&buffer[..read]);
            let text = String::from_utf8_lossy(&received).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length: usize = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse().unwrap())
                    })
                    .expect("a content length");
                if body.len() >= length {
                    break (head.to_owned(), body[..length].to_owned());
                }
            }
            assert!(read > 0, "the connection closed early");
        };
        let status = answer.0.split(' ').nth(1).unwrap().parse().unwrap();
        (status, answer.1)
    }

    /// The serve loop over the acceptor: each request carries the peer of
    /// its connection's verified leaf; a refused handshake is logged once,
    /// by the acceptor at DEBUG with its reason class, not again by the
    /// loop.
    #[tokio::test]
    async fn the_serve_loop_serves_the_verified_peer() {
        let capture = crate::audit_sink::test_logs::Capture::start();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new().route(
            OPERATORS,
            get(|peer: AdminPeer| async move { peer.public_identity().to_owned() }),
        );
        let limits = ServeLimits::default()
            .with_handshakes_per_source(64)
            .and_then(|limits| limits.with_requests_in_flight(1_024))
            .unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(serve_router(
            listener,
            server().handshake(),
            router,
            Deadlines::fixed([Duration::from_secs(60); 4]),
            limits,
            async move {
                let _ = stopped.await;
            },
        ));
        let served = Served::of(address, stop, task);
        for name in ["client_ed25519", "client_p256"] {
            assert_eq!(
                request(address, Client::of(name)).await,
                (200, identity_of(name))
            );
        }
        // A refused handshake serves nothing, and the loop goes on.
        let (config, _) = Client::of("client_p384").config();
        let stream = TcpStream::connect(address).await.unwrap();
        if let Ok(mut stream) = TlsConnector::from(config)
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
        {
            let mut buffer = Vec::new();
            let read =
                tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut buffer))
                    .await
                    .expect("the server closes the connection");
            assert!(buffer.is_empty(), "{read:?}");
        }
        assert_eq!(
            request(address, Client::of("client_ed25519")).await,
            (200, identity_of("client_ed25519"))
        );
        served.shutdown().await.unwrap();
        let logs = capture.logs();
        let handshakes: Vec<&str> = logs
            .lines()
            .filter(|line| {
                line.contains("an admin handshake") || line.contains("an admin TLS handshake")
            })
            .collect();
        assert_eq!(handshakes.len(), 1, "one line for the refusal: {logs}");
        assert!(handshakes[0].contains("DEBUG"), "{logs}");
        assert!(
            handshakes[0].contains(
                "an admin TLS handshake was refused class=\"client certificate refused\""
            ),
            "{logs}"
        );
    }

    /// One CA key type of [`a_measurement_of_the_pre_auth_cost`]: the
    /// fixtures whose keys its anchors take (cycled over the bundles; a
    /// verifier keeps nothing between calls, so a repeated key costs the
    /// same), and the fixture whose key makes the crafted signatures with
    /// `scheme`, under the certificate signature `algorithm`.
    struct KeyType {
        label: &'static str,
        anchor_keys: &'static [&'static str],
        signer: &'static str,
        scheme: SignatureScheme,
        algorithm: AlgorithmIdentifier,
        /// The signature checks of the `refs` column: 1, then 16 per
        /// bundle of the 15 (241), or 15 per bundle (226) where the leaf's
        /// ECDSA P-256 signature cannot be checked under the key type.
        refs_checks: usize,
    }

    /// The CA key types of the fixtures, each with a signature algorithm
    /// the listener takes on a chain ([`CHAIN_ALGORITHMS`]).
    const KEY_TYPES: [KeyType; 6] = [
        KeyType {
            label: "P-256",
            anchor_keys: &[
                "client_p256",
                "server_localhost",
                "server_sentinel",
                "server_wrong_name",
                "server_unrelated_ca",
                "server_cn_only",
                "client_rsa_ca_p256",
                "client_p384_ca_p256",
            ],
            signer: "client_p256",
            scheme: SignatureScheme::ECDSA_NISTP256_SHA256,
            algorithm: alg_id::ECDSA_SHA256,
            refs_checks: 241,
        },
        KeyType {
            label: "P-384",
            anchor_keys: &["client_p384", "client_ca_p384"],
            signer: "client_p384",
            scheme: SignatureScheme::ECDSA_NISTP384_SHA384,
            algorithm: alg_id::ECDSA_SHA384,
            refs_checks: 241,
        },
        KeyType {
            label: "P-521",
            anchor_keys: &["client_p521", "server_localhost_p521"],
            signer: "client_p521",
            scheme: SignatureScheme::ECDSA_NISTP521_SHA512,
            algorithm: alg_id::ECDSA_SHA512,
            refs_checks: 241,
        },
        KeyType {
            label: "RSA-2048",
            anchor_keys: &["client_rsa2048", "client_ca_rsa"],
            signer: "client_rsa2048",
            scheme: SignatureScheme::RSA_PKCS1_SHA256,
            algorithm: alg_id::RSA_PKCS1_SHA256,
            refs_checks: 226,
        },
        KeyType {
            label: "RSA-8192",
            anchor_keys: &["client_rsa8192", "server_localhost_rsa8192"],
            signer: "client_rsa8192",
            scheme: SignatureScheme::RSA_PKCS1_SHA256,
            algorithm: alg_id::RSA_PKCS1_SHA256,
            refs_checks: 226,
        },
        KeyType {
            label: "Ed25519",
            anchor_keys: &[
                "client_ed25519",
                "server_localhost_ed25519",
                "client_unrelated_ca",
                "client_ca2_ed25519",
                "client_rsa_ca_ed25519",
                "client_p384_ca_ed25519",
                "client_cross_leaf",
                "client_ed25519_mldsa_ca",
            ],
            signer: "client_ed25519",
            scheme: SignatureScheme::ED25519,
            algorithm: alg_id::ED25519,
            refs_checks: 226,
        },
    ];

    /// `certificate` with its signature algorithm (in the TBS and outside
    /// it) `algorithm` and its signature `signature`: a signature of the
    /// key type's own form and size, made over another message, so it
    /// costs a full check under any key and verifies under none.
    fn with_signature(
        certificate: &CertificateDer<'_>,
        algorithm: AlgorithmIdentifier,
        signature: &[u8],
    ) -> CertificateDer<'static> {
        let certificate = with_signature_algorithm(certificate, algorithm);
        let [(0x30, outer)] = &elements(certificate.as_ref())[..] else {
            panic!("a certificate is one SEQUENCE");
        };
        let mut parts = elements(outer);
        assert_eq!(parts[2].0, 0x03, "the signature is a BIT STRING");
        parts[2].1 = [&[0x00][..], signature].concat();
        CertificateDer::from(tlv(0x30, &encode(&parts)))
    }

    /// `certificate` (a CA) with its basicConstraints `CA:TRUE` and no
    /// path length, so a crafted chain of it reaches the cap of
    /// intermediates (the fixtures' CAs have a path length of 0 or 1).
    fn without_path_length(certificate: &CertificateDer<'_>) -> CertificateDer<'static> {
        let [(0x30, outer)] = &elements(certificate.as_ref())[..] else {
            panic!("a certificate is one SEQUENCE");
        };
        let mut parts = elements(outer);
        let mut tbs = tbs_fields(certificate);
        let (0xa3, wrapped) = &tbs[7] else {
            panic!("the extensions");
        };
        let [(0x30, list)] = &elements(wrapped)[..] else {
            panic!("the extensions are one SEQUENCE");
        };
        let mut extensions = elements(list);
        let mut found = 0;
        for (_, extension) in &mut extensions {
            let mut fields = elements(extension);
            if fields[0] == (0x06, vec![0x55, 0x1d, 0x13]) {
                let last = fields.len() - 1;
                fields[last] = (0x04, tlv(0x30, &tlv(0x01, &[0xff])));
                *extension = encode(&fields);
                found += 1;
            }
        }
        assert_eq!(found, 1, "one basicConstraints extension");
        tbs[7] = (0xa3, tlv(0x30, &encode(&extensions)));
        parts[0].1 = encode(&tbs);
        CertificateDer::from(tlv(0x30, &encode(&parts)))
    }

    /// A verification algorithm of the listener's that counts its
    /// signature checks in `checks`.
    #[derive(Debug)]
    struct Counted {
        inner: &'static dyn SignatureVerificationAlgorithm,
        checks: &'static AtomicUsize,
    }

    impl SignatureVerificationAlgorithm for Counted {
        fn verify_signature(
            &self,
            public_key: &[u8],
            message: &[u8],
            signature: &[u8],
        ) -> Result<(), InvalidSignature> {
            self.checks.fetch_add(1, Ordering::SeqCst);
            self.inner.verify_signature(public_key, message, signature)
        }

        fn public_key_alg_id(&self) -> AlgorithmIdentifier {
            self.inner.public_key_alg_id()
        }

        fn signature_alg_id(&self) -> AlgorithmIdentifier {
            self.inner.signature_alg_id()
        }

        fn fips(&self) -> bool {
            self.inner.fips()
        }
    }

    /// The listener's provider with each chain algorithm counting its
    /// signature checks in `checks` (leaked: the provider's table holds
    /// `'static` slices).
    fn counting(checks: &'static AtomicUsize) -> Arc<CryptoProvider> {
        let base = provider();
        let all: Vec<&'static dyn SignatureVerificationAlgorithm> = base
            .signature_verification_algorithms
            .all
            .iter()
            .map(|inner| {
                let counted: &'static Counted = Box::leak(Box::new(Counted {
                    inner: *inner,
                    checks,
                }));
                counted as &'static dyn SignatureVerificationAlgorithm
            })
            .collect();
        let mut provider = (*base).clone();
        provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
            all: all.leak(),
            mapping: base.signature_verification_algorithms.mapping,
        };
        Arc::new(provider)
    }

    /// A verifier of `stores` (references `ops-00`, `ops-01` and on, in
    /// order) with the listener's provider, and the same with `counting`, a
    /// counting one ([`counting`], made once per measurement: it leaks its
    /// table).
    struct Measured {
        timed: AdminClientVerifier,
        counted: AdminClientVerifier,
    }

    impl Measured {
        fn of(stores: &[RootCertStore], counting: &Arc<CryptoProvider>) -> Self {
            let names: Vec<String> = (0..stores.len())
                .map(|index| format!("ops-{index:02}"))
                .collect();
            let bundles = || names.iter().map(String::as_str).zip(stores);
            Self {
                timed: AdminClientVerifier::new(bundles(), &provider()),
                counted: AdminClientVerifier::new(bundles(), counting),
            }
        }

        /// The outcome of `call` and its signature checks, through the
        /// counting verifier, then the median wall time in milliseconds of
        /// `runs` calls through the listener's (after one to warm up).
        fn cost<T>(
            &self,
            checks: &AtomicUsize,
            runs: usize,
            call: impl Fn(&AdminClientVerifier) -> T,
        ) -> (T, usize, f64) {
            let before = checks.load(Ordering::SeqCst);
            let outcome = call(&self.counted);
            let count = checks.load(Ordering::SeqCst) - before;
            std::hint::black_box(call(&self.timed));
            let mut samples: Vec<f64> = (0..runs)
                .map(|_| {
                    let start = std::time::Instant::now();
                    std::hint::black_box(call(&self.timed));
                    start.elapsed().as_secs_f64() * 1000.0
                })
                .collect();
            samples.sort_by(f64::total_cmp);
            (outcome, count, samples[samples.len() / 2])
        }
    }

    /// `verify_client_cert` of `chain` (its leaf, then its intermediates)
    /// at `now`, its outcome only.
    fn verify_at<'a>(
        chain: &'a [CertificateDer<'static>],
        now: UnixTime,
    ) -> impl Fn(&AdminClientVerifier) -> Result<(), Error> + 'a {
        move |verifier| {
            verifier
                .verify_client_cert(&chain[0], &chain[1..], now)
                .map(|_| ())
        }
    }

    /// A measurement, not a check of timing (S7b-4's cost row; the S7
    /// note's 7.2, Cost): the pre-authentication CPU of the listener's
    /// chain verification with 16 client CA bundles and a crafted chain at
    /// the cap of [`MAX_INTERMEDIATES`], for each CA key type of the
    /// fixtures, printed as a table of the median of 25 calls (one call in
    /// a debug build, whose times mean nothing). Run it alone in a release
    /// build:
    ///
    /// `cargo nextest run --release -p skyoauth-service --run-ignored only
    /// --no-capture -E 'test(a_measurement_of_the_pre_auth_cost)'`
    ///
    /// The chain: the leaf `client_ed25519` (issued by the client CA's
    /// name X) and 3 intermediates with subject and issuer X, each with its
    /// own key, made from the client CA without its path length; leaf and
    /// intermediates carry a signature of the key type made over another
    /// message, so each anchor check costs a full verification and fails.
    /// The columns, each with its signature checks (counted through a
    /// provider whose algorithms count, and asserted where the path build
    /// fixes them):
    ///
    /// - `verify16`: one `verify_client_cert` with 16 bundles, each one
    ///   anchor named X with a key of the type: 16 partial paths (the leaf
    ///   alone, then 3 + 3·2 + 3·2·1) each ending in one check, 256.
    /// - `verify1`: the same with the first bundle only, 16.
    /// - `refs`: the references pass after the handshake of the real leaf
    ///   (unchanged) with the same intermediates, whose handshake the
    ///   first bundle (the client CA) accepts at once, while the other 15
    ///   each hold an anchor named X of the type: 1 check, then 16 per
    ///   bundle (15 where the leaf's P-256 signature does not fit the key).
    /// - `noname`: the crafted chain with 16 bundles whose anchors are of
    ///   the type but named otherwise: no partial path reaches an anchor,
    ///   no check.
    ///
    /// The baseline is one `verify_client_cert` of the real leaf alone
    /// under the client CA's bundle, 1 check. Timing is not asserted: the
    /// table is read by a person, so the test cannot fail on a slow host.
    #[test]
    #[ignore = "a measurement: run alone in a release build (see its docs)"]
    fn a_measurement_of_the_pre_auth_cost() {
        static CHECKS: AtomicUsize = AtomicUsize::new(0);
        let runs = if cfg!(debug_assertions) { 1 } else { 25 };
        let fixture = Fixture::load();
        let certificate = |name: &str| certificates(&fixture, &[name]).remove(0);
        let fields = |name: &str| tbs_fields(&certificate(name));
        let name = fields("client_ca")[5].clone();
        let other_name = fields("unrelated_ca")[5].clone();
        let leaf = certificate("client_ed25519");
        let template = without_path_length(&certificate("client_ca"));
        let anchor_template = certificate("client_ca_2");
        let now = at(CLOCK);
        let anchor = |name: &(u8, Vec<u8>), key: &str| {
            let mut store = RootCertStore::empty();
            let (added, ignored) = store.add_parsable_certificates([crafted(
                &anchor_template,
                name,
                name,
                &fields(key)[6],
            )]);
            assert_eq!((added, ignored), (1, 0));
            store
        };
        let counting = counting(&CHECKS);
        let baseline = Measured::of(&[roots(&fixture, "client_ca")], &counting);
        let alone = [leaf.clone()];
        let (outcome, checks, baseline_ms) = baseline.cost(&CHECKS, runs, verify_at(&alone, now));
        assert_eq!((outcome, checks), (Ok(()), 1), "the baseline");

        println!(
            "pre-auth handshake cost, {} build, {} threads available, median of {runs} \
             call(s) in ms (signature checks):",
            if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            },
            std::thread::available_parallelism().map_or(0, std::num::NonZero::get),
        );
        println!("baseline (one bundle, the leaf alone): {baseline_ms:.3} (1)");
        println!(
            "{:<9}{:>18}{:>16}{:>18}{:>16}",
            "CA key", "verify16", "verify1", "refs", "noname"
        );
        for key_type in &KEY_TYPES {
            let signature = aws_lc_rs::default_provider()
                .key_provider
                .load_private_key(private_key(&fixture, key_type.signer))
                .unwrap()
                .choose_scheme(&[key_type.scheme])
                .expect("the key signs with its scheme")
                .sign(b"not a certificate")
                .unwrap();
            let signed = |certificate: &CertificateDer<'_>| {
                with_signature(certificate, key_type.algorithm, &signature)
            };
            let intermediates: Vec<CertificateDer<'static>> =
                ["client_ca_2", "unrelated_ca", "server_ca"]
                    .iter()
                    .map(|key| signed(&crafted(&template, &name, &name, &fields(key)[6])))
                    .collect();
            assert_eq!(intermediates.len(), MAX_INTERMEDIATES, "at the cap");
            let mut chain = vec![signed(&leaf)];
            chain.extend(intermediates.iter().cloned());
            let mut real_chain = vec![leaf.clone()];
            real_chain.extend(intermediates.iter().cloned());
            let keys = key_type.anchor_keys.iter().cycle();
            let named: Vec<RootCertStore> = keys
                .clone()
                .take(16)
                .map(|key| anchor(&name, key))
                .collect();
            let other_named: Vec<RootCertStore> = keys
                .clone()
                .take(16)
                .map(|key| anchor(&other_name, key))
                .collect();
            let mut after_client_ca = vec![roots(&fixture, "client_ca")];
            after_client_ca.extend(named.iter().take(15).cloned());

            let (outcome, checks16, verify16) =
                Measured::of(&named, &counting).cost(&CHECKS, runs, verify_at(&chain, now));
            let error = outcome.expect_err("no bundle verifies the crafted chain");
            assert!(!is_budget(&error), "{error:?}");
            assert_eq!(
                checks16, 256,
                "{}: 16 partial paths in each of 16",
                key_type.label
            );
            let (outcome, checks1, verify1) =
                Measured::of(&named[..1], &counting).cost(&CHECKS, runs, verify_at(&chain, now));
            assert!(outcome.is_err());
            assert_eq!(checks1, 16, "{}: 16 partial paths", key_type.label);
            let (outcome, checks_refs, refs) = Measured::of(&after_client_ca, &counting).cost(
                &CHECKS,
                runs,
                |verifier: &AdminClientVerifier| {
                    verifier.references(&real_chain[0], &real_chain[1..], now)
                },
            );
            assert_eq!(outcome.expect("no budget error"), references(&["ops-00"]));
            assert_eq!(
                checks_refs, key_type.refs_checks,
                "{}: the references pass",
                key_type.label
            );
            let (outcome, checks_none, noname) =
                Measured::of(&other_named, &counting).cost(&CHECKS, runs, verify_at(&chain, now));
            assert!(outcome.is_err());
            assert_eq!(checks_none, 0, "{}: no anchor of the name", key_type.label);
            println!(
                "{:<9}{:>18}{:>16}{:>18}{:>16}",
                key_type.label,
                format!("{verify16:.3} ({checks16})"),
                format!("{verify1:.3} ({checks1})"),
                format!("{refs:.3} ({checks_refs})"),
                format!("{noname:.3} ({checks_none})"),
            );
        }
    }
}
