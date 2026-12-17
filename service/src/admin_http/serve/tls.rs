//! The admin listener's TLS acceptor (S7b-3 of
//! `docs/proposals/s7-admin-listener.md`, sections 7.1 and 7.2): the
//! listener's narrowed `aws-lc-rs` provider ([`provider`]), the client
//! certificate verifier ([`AdminClientVerifier`], one inner `webpki`
//! verifier per configured trust anchor reference), the `ServerConfig`
//! ([`AdminTls::new`]), and the handshake that turns an accepted TCP stream
//! into a [`TlsAccepted`] connection carrying its verified [`AdminPeer`].
//!
//! Nothing serves it yet: the wiring (S7b-4) builds an [`AdminTls`] from the
//! listener's configuration at start and passes [`AdminTls::handshake`] to
//! the serve loop, so this module sits under `mod serve`'s
//! `expect(dead_code)`. It is a child of `serve` so that [`TlsAccepted`] can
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
//! [`AdminClientVerifier::verify_client_cert`], in the handshake: the chain
//! must verify, for client authentication at the handshake's time, under at
//! least one configured bundle (the inner verifiers, in reference order;
//! else the first refusal that is not `UnknownIssuer`, or `UnknownIssuer`);
//! then the leaf's key must be an identity key, Ed25519 or ECDSA P-256 in
//! its one form (`canonical_public_identity_with_algorithm`), else
//! `ApplicationVerificationFailure` (alert `access_denied`). Client
//! authentication is mandatory, the CertificateRequest names no CA (Q14),
//! and its `signature_algorithms` is [`VERIFY_SCHEMES`]. The signature
//! algorithm policy refuses nothing here (Q8); slice 4's `blocked` refusal
//! goes where the leaf's algorithm is known, keyed by its policy key.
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
    io,
    pin::Pin,
    sync::{Arc, LazyLock},
};

use tokio::net::TcpStream;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        CertificateError, DigitallySignedStruct, DistinguishedName, Error, NamedGroup,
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

use super::super::config::listener::{AdminListenerConfig, ListenerConfigError};
use super::{Accepted, AdminPeer, sealed};
use crate::identity::{IdentityError, canonical_public_identity_with_algorithm};

/// The listener's key exchange groups, exactly: the hybrid post-quantum
/// group and X25519 (listed hybrid first for completeness only; the
/// client's order picks between them).
pub(in crate::admin_http) const KX_GROUPS: [NamedGroup; 2] =
    [NamedGroup::X25519MLKEM768, NamedGroup::X25519];

/// The one ALPN protocol the listener serves.
const HTTP_1_1: &[u8] = b"http/1.1";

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

/// The provider's schemes the listener refuses by name (Q12).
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
    /// for client authentication), or `UnknownIssuer`.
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
                Err(error) if refusal == unknown => refusal = error,
                Err(_) => {}
            }
        }
        Err(refusal)
    }

    /// The set of references: every configured reference whose bundle's
    /// verifier accepts the chain at `now` (more than one through
    /// cross-certification, Q13), each once.
    fn references(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> BTreeSet<String> {
        self.inner
            .iter()
            .filter(|inner| {
                inner
                    .verifier
                    .verify_client_cert(end_entity, intermediates, now)
                    .is_ok()
            })
            .map(|inner| inner.reference.clone())
            .collect()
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
        self.verify_chain(end_entity, intermediates, now)?;
        let spki = ParsedCertificate::try_from(end_entity)?.subject_public_key_info();
        // The leaf rule: an identity key (Ed25519 or ECDSA P-256 in its one
        // form), whatever its issuer's family. Slice 4's `blocked` refusal
        // of the signature algorithm policy goes here, keyed by the policy
        // key of the algorithm this returns (Q8).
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
            Some(tls) => Self::Tls(tls.clone()),
            None => Self::Io(error.kind()),
        }
    }

    /// The reason class a DEBUG line names: nothing of the peer.
    fn class(&self) -> &'static str {
        match self {
            Self::Tls(Error::InvalidCertificate(_) | Error::NoCertificatesPresented)
            | Self::NoCertificate
            | Self::NoReference
            | Self::Identity(_) => "client certificate refused",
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
        let references = self.verifier.references(leaf, intermediates, now);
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
        sync::{Arc, Mutex},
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
            pki_types::{ServerName, SubjectPublicKeyInfoDer},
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
    /// drops ([`TLS13_SCHEMES`]).
    #[tokio::test]
    async fn identity_leaves_under_rsa_and_p384_issuers_are_accepted() {
        for (ca, leaves) in [
            (
                "client_ca_rsa",
                ["client_rsa_ca_ed25519", "client_rsa_ca_p256"],
            ),
            (
                "client_ca_p384",
                ["client_p384_ca_ed25519", "client_p384_ca_p256"],
            ),
        ] {
            let tls = server_with(&[("ops-a", "client_ca"), ("ops-i", ca)], CLOCK);
            for name in leaves {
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
            assert!(read.is_err() || buffer.is_empty());
            assert!(buffer.is_empty());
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
}
