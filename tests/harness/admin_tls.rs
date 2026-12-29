//! The admin TLS harness: the client side of the A22 and A49 stages over
//! real mutual TLS (docs/proposals/s7-admin-listener.md, 7.5 step 6).
//!
//! What it holds, and what its tests check (no admin listener and no
//! database):
//!
//! - [`Fixture`], a reader of the committed TLS test set
//!   `tests/conformance/fixtures/_tls/tls.test-key.json` (layout §1.3) that
//!   finds an entry by its `name`, across `certificates` and `key_files`,
//!   only when exactly one entry has that name, never by position;
//! - [`ENTRIES`], every certificate entry the stages use, with its role,
//!   issuer and validity window;
//! - [`client_config`], a blocking `rustls` client of `aws-lc-rs`'s default
//!   provider, TLS 1.3, offering `http/1.1`, trusting `server_ca`, at the
//!   fixture's clock, presenting a fixture chain and key as given (or
//!   nothing), the key always answering with a signer for a scheme the
//!   listener lists, so every leaf reaches the server's certificate checks
//!   (the ML-DSA leaf and the mismatched key through a signature that does
//!   not verify: see [`Claiming`]); [`client_config_tls12`], the same
//!   client speaking TLS 1.2 only; and [`client_config_recording`], the
//!   same client whose key records the signature schemes it is offered
//!   ([`OfferedSchemes`]);
//! - [`connect`] and [`open_tls`], whose sockets carry a read and a write
//!   timeout, so a hung peer fails a test instead of hanging it;
//! - [`HttpConnection`], a minimal HTTP/1.1 client written by hand over a
//!   blocking stream: [`Request`] out, [`Answer`] in, framed by
//!   `Content-Length` only, keep-alive across exchanges, bytes left after
//!   an exchange's answer refused as mis-framing; a [`Request::raw`]
//!   request is the one the harness does not frame, sent as given;
//! - [`credential_identity`], the canonical public identity of a fixture
//!   leaf, the `public_identity` a stage enrolls for it.
//!
//! The client is blocking: a stage whose server runs on the test's tokio
//! runtime calls it inside `tokio::task::spawn_blocking`. A server a stage
//! starts through the serve entry point uses `AdminTls::new`, whose clock
//! is `DefaultTimeProvider`, the system clock, while the client uses the
//! fixture's; every outcome agrees at both because every entry of
//! [`ENTRIES`] is valid from 2026-01-01 to 2126-01-01 except
//! `client_expired`, which ended on 2026-02-01, which
//! `the_windows_the_stages_rely_on_are_in_the_certificates` and
//! `the_entries_verify_inside_their_windows_only` pin (both at fixed
//! instants, so neither depends on the day it runs). The fixture's other
//! entries (`server_expired`, `server_not_yet_valid`) are no stage's.
//!
//! Some tests run an in-process `rustls` server on a loopback thread (with
//! socket timeouts, no sleeps) to show how the client classifies real
//! handshakes: these are the harness's own, not the admin listener.
//!
//! The stages over the real admin listener (`security::a22_tls`,
//! `security::a22_tls_writes`, `security::a22_tls_write_refusals` and
//! `security::a49_tls`) start it
//! through the service's serve entry point (`admin_http::AdminListener`,
//! S7b-4) with `security::tls_fixture`, which names the service's types;
//! this module names none of `admin_http`'s. These tests test the harness,
//! not the service: no name here matches `a\d\d_`, and no stage of
//! `tests/conformance/scenarios.toml` lists them (layout §3).

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::Duration,
};

use axum::{
    body::Bytes,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
    SignatureAlgorithm, SignatureScheme, StreamOwned,
    client::ResolvesClientCert,
    crypto::aws_lc_rs,
    pki_types::{
        CertificateDer, PrivateKeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
        pem::PemObject,
    },
    server::ParsedCertificate,
    sign::{CertifiedKey, Signer, SigningKey},
    time_provider::TimeProvider,
    version,
};
use serde_json::Value;
use skyoauth_service::identity::canonical_public_identity;

use crate::security::wire_fixture::Answer;

// ---------------------------------------------------------------------------
// The fixture reader

fn fixture_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/fixtures/_tls/tls.test-key.json")
}

/// The committed TLS test set. Panic messages name an entry and a member,
/// never PEM text.
pub(crate) struct Fixture {
    json: Value,
}

/// Why no single entry was found for a name.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Lookup {
    Missing,
    /// This many entries have the name.
    Ambiguous(usize),
}

impl Fixture {
    pub(crate) fn load() -> Self {
        let path = fixture_path();
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("the TLS fixture {}: {err}", path.display()));
        let json = serde_json::from_str(&text)
            .unwrap_or_else(|err| panic!("the TLS fixture is no JSON: {err}"));
        Self::from_json(json)
    }

    /// A fixture of `json`, after checking its envelope.
    fn from_json(json: Value) -> Self {
        assert_eq!(json["fixture_version"], 1, "the TLS fixture's version");
        assert_eq!(
            json["kind"], "tls_test_certificates",
            "the TLS fixture's kind"
        );
        Self { json }
    }

    fn list(&self, list: &str) -> &[Value] {
        self.json[list]
            .as_array()
            .unwrap_or_else(|| panic!("the TLS fixture has no list {list}"))
    }

    /// The one entry named `name`, in `certificates` or `key_files`.
    pub(crate) fn find(&self, name: &str) -> Result<&Value, Lookup> {
        let found: Vec<&Value> = ["certificates", "key_files"]
            .iter()
            .flat_map(|list| self.list(list))
            .filter(|entry| entry["name"] == name)
            .collect();
        match found[..] {
            [entry] => Ok(entry),
            [] => Err(Lookup::Missing),
            _ => Err(Lookup::Ambiguous(found.len())),
        }
    }

    /// [`Fixture::find`], panicking when no single entry has the name.
    pub(crate) fn entry(&self, name: &str) -> &Value {
        self.find(name)
            .unwrap_or_else(|lookup| panic!("TLS fixture entry {name}: {lookup:?}"))
    }

    /// The string member `member` of the entry `name`.
    pub(crate) fn text(&self, name: &str, member: &str) -> &str {
        self.entry(name)[member]
            .as_str()
            .unwrap_or_else(|| panic!("TLS fixture entry {name}: no string {member}"))
    }

    pub(crate) fn role(&self, name: &str) -> &str {
        self.text(name, "role")
    }

    pub(crate) fn issuer(&self, name: &str) -> &str {
        self.text(name, "issuer")
    }

    /// The PEM text of the entry's certificate.
    pub(crate) fn certificate_pem(&self, name: &str) -> &str {
        self.text(name, "certificate")
    }

    /// The PEM text of the entry's private key (or the key file's whole
    /// text).
    pub(crate) fn private_key_pem(&self, name: &str) -> &str {
        self.text(name, "private_key")
    }

    /// The entry's certificate, which must be exactly one PEM section.
    pub(crate) fn certificate(&self, name: &str) -> CertificateDer<'static> {
        let sections: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(self.certificate_pem(name).as_bytes())
                .collect::<Result<_, _>>()
                .unwrap_or_else(|_| panic!("TLS fixture entry {name}: unreadable certificate"));
        match <[_; 1]>::try_from(sections) {
            Ok([certificate]) => certificate,
            Err(sections) => panic!(
                "TLS fixture entry {name}: {} certificate sections",
                sections.len()
            ),
        }
    }

    /// The certificates of `names`, in that order: a chain to present.
    pub(crate) fn chain(&self, names: &[&str]) -> Vec<CertificateDer<'static>> {
        names.iter().map(|name| self.certificate(name)).collect()
    }

    /// The entry's private key (the first PEM key section).
    pub(crate) fn private_key(&self, name: &str) -> PrivateKeyDer<'static> {
        PrivateKeyDer::from_pem_slice(self.private_key_pem(name).as_bytes())
            .unwrap_or_else(|_| panic!("TLS fixture entry {name}: unreadable private key"))
    }

    /// A trust store of the CA entries `names`, each parsed as an anchor.
    pub(crate) fn roots(&self, names: &[&str]) -> RootCertStore {
        for name in names {
            assert_eq!(self.role(name), "ca", "TLS fixture entry {name}: no CA");
        }
        let mut roots = RootCertStore::empty();
        let (added, ignored) = roots.add_parsable_certificates(self.chain(names));
        assert_eq!((added, ignored), (names.len(), 0), "the anchors {names:?}");
        roots
    }

    /// A top-level string member of the envelope, such as `clock`.
    pub(crate) fn envelope_text(&self, member: &str) -> &str {
        self.json[member]
            .as_str()
            .unwrap_or_else(|| panic!("the TLS fixture has no string {member}"))
    }

    /// The fixture's `clock_unix`, in seconds.
    pub(crate) fn clock_unix(&self) -> u64 {
        self.json["clock_unix"]
            .as_u64()
            .expect("the TLS fixture's clock_unix")
    }

    /// The fixture's clock as `rustls` takes it.
    pub(crate) fn clock(&self) -> Arc<dyn TimeProvider> {
        Arc::new(FixedClock(at(self.clock_unix())))
    }
}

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

// ---------------------------------------------------------------------------
// The entries the stages use

/// An entry's `role` in the fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Ca,
    Server,
    Client,
}

impl Role {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ca => "ca",
            Self::Server => "server",
            Self::Client => "client",
        }
    }
}

/// The start of the window of every CA and good leaf.
pub(crate) const VALID_FROM: &str = "2026-01-01T00:00:00Z";
/// Its end: every outcome of a stage is the same at the fixture's clock and
/// on any day before this one.
pub(crate) const VALID_UNTIL: &str = "2126-01-01T00:00:00Z";
/// The end of `client_expired`'s window: it is expired at the fixture's
/// clock and on every later day.
pub(crate) const EXPIRED_AFTER: &str = "2026-02-01T00:00:00Z";

/// The validity windows the stages rely on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Window {
    /// [`VALID_FROM`] to [`VALID_UNTIL`].
    Century,
    /// [`VALID_FROM`] to [`EXPIRED_AFTER`].
    Expired,
}

impl Window {
    /// `not_before` and `not_after`.
    pub(crate) fn bounds(self) -> (&'static str, &'static str) {
        match self {
            Self::Century => (VALID_FROM, VALID_UNTIL),
            Self::Expired => (VALID_FROM, EXPIRED_AFTER),
        }
    }
}

/// A certificate entry the stages use.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Entry {
    pub(crate) name: &'static str,
    pub(crate) role: Role,
    pub(crate) issuer: &'static str,
    pub(crate) window: Window,
}

const fn entry(name: &'static str, role: Role, issuer: &'static str) -> Entry {
    Entry {
        name,
        role,
        issuer,
        window: Window::Century,
    }
}

/// Every certificate entry the admin TLS stages use: the server's chain,
/// the CAs of its references (and `unrelated_ca`, in none), and every
/// client leaf a stage presents. The other server leaves are no stage's:
/// of them only `server_localhost_mldsa65` is refused at start (its key is
/// no `ServerKeyKind`: `UnsupportedServerKey`, tested in
/// `admin_http::config::listener`). `server_localhost_ed25519`, `_p521`
/// and `_rsa8192` load and build (tested there and in
/// `admin_http::serve::tls`), and the expired, not yet valid, wrong-name,
/// CN-only, unrelated-CA and sentinel leaves start as well: nothing under
/// `admin_http`'s configuration or serve code checks the server
/// certificate's validity or names (only that it parses, the key's kind
/// and that the key matches it), so what they change is what a client
/// makes of them.
pub(crate) const ENTRIES: &[Entry] = &[
    entry("server_ca", Role::Ca, "server_ca"),
    entry("server_localhost", Role::Server, "server_ca"),
    entry("client_ca", Role::Ca, "client_ca"),
    entry("client_ca_2", Role::Ca, "client_ca_2"),
    entry("unrelated_ca", Role::Ca, "unrelated_ca"),
    entry("cross_root_a", Role::Ca, "cross_root_a"),
    entry("cross_root_b", Role::Ca, "cross_root_b"),
    entry("client_cross_ca", Role::Ca, "cross_root_a"),
    entry("client_cross_ca_by_b", Role::Ca, "cross_root_b"),
    entry("client_ca_mldsa65", Role::Ca, "client_ca_mldsa65"),
    entry("client_ca_rsa", Role::Ca, "client_ca_rsa"),
    entry("client_ca_p384", Role::Ca, "client_ca_p384"),
    entry("client_ed25519", Role::Client, "client_ca"),
    entry("client_p256", Role::Client, "client_ca"),
    entry("client_unrelated_ca", Role::Client, "unrelated_ca"),
    Entry {
        window: Window::Expired,
        ..entry("client_expired", Role::Client, "client_ca")
    },
    entry("client_p384", Role::Client, "client_ca"),
    entry("client_rsa2048", Role::Client, "client_ca"),
    entry("client_p521", Role::Client, "client_ca"),
    entry("client_rsa8192", Role::Client, "client_ca"),
    entry("client_mldsa65", Role::Client, "client_ca"),
    entry("client_ed25519_mldsa_ca", Role::Client, "client_ca_mldsa65"),
    entry("client_ed25519_mismatched_key", Role::Client, "client_ca"),
    entry("client_ca2_ed25519", Role::Client, "client_ca_2"),
    entry("client_cross_leaf", Role::Client, "client_cross_ca"),
    entry("client_rsa_ca_ed25519", Role::Client, "client_ca_rsa"),
    entry("client_p384_ca_p256", Role::Client, "client_ca_p384"),
    entry("client_rsa_ca_p256", Role::Client, "client_ca_rsa"),
    entry("client_p384_ca_ed25519", Role::Client, "client_ca_p384"),
];

// ---------------------------------------------------------------------------
// The client

/// The name the client connects to (a SAN of `server_localhost`).
pub(crate) const SERVER_NAME: &str = "localhost";
/// The one ALPN protocol the client offers.
pub(crate) const HTTP_1_1: &[u8] = b"http/1.1";
/// The signature schemes the admin listener's `CertificateRequest` lists
/// (`VERIFY_SCHEMES` in `service/src/admin_http/serve/tls.rs`, a private
/// constant of the service, copied here). The client's `rustls` drops the
/// three RSA PKCS#1 ones (no TLS 1.3 CertificateVerify uses them) before it
/// asks for a signer, leaving [`TLS13_SCHEMES`].
pub(crate) const LISTENER_SCHEMES: [SignatureScheme; 10] = [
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
/// The schemes of [`LISTENER_SCHEMES`] a TLS 1.3 CertificateVerify can
/// carry, in the listener's order: the ones a client signer may claim.
pub(crate) const TLS13_SCHEMES: [SignatureScheme; 7] = [
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
];
/// Every scheme a key of the default provider signs with: where a
/// [`Claiming`] key finds its own signer when it has none of the offered.
const OWN_SCHEMES: [SignatureScheme; 13] = [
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
    SignatureScheme::ML_DSA_44,
    SignatureScheme::ML_DSA_65,
    SignatureScheme::ML_DSA_87,
];
/// The bound of every connect, read and write of the stages.
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// A chain and key to present, by fixture entry names.
#[derive(Debug, Clone)]
pub(crate) struct Presentation {
    pub(crate) chain: Vec<&'static str>,
    pub(crate) key: &'static str,
}

impl Presentation {
    /// The leaf `name`'s certificate alone, with its key.
    pub(crate) fn leaf(name: &'static str) -> Self {
        Self {
            chain: vec![name],
            key: name,
        }
    }

    /// The chain with `name` appended (an intermediate).
    pub(crate) fn with_intermediate(mut self, name: &'static str) -> Self {
        self.chain.push(name);
        self
    }
}

/// The client's certificate, offered as given: the key is not checked
/// against the leaf, so the mismatched key reaches the server, whose checks
/// refuse it. `rustls` sends the chain only when the key gives it a signer
/// for a scheme the server's `CertificateRequest` lists, and the listener's
/// list has no ML-DSA scheme ([`LISTENER_SCHEMES`]), so the key is a
/// [`Claiming`] one: every leaf, `client_mldsa65` included, reaches the
/// server, which checks the certificate (the chain and the leaf rule)
/// when it arrives, before the CertificateVerify.
#[derive(Debug)]
struct Presenting(Option<Arc<CertifiedKey>>);

impl ResolvesClientCert for Presenting {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.0.clone()
    }

    fn has_certs(&self) -> bool {
        self.0.is_some()
    }
}

/// A client key that always gives a signer for an offered TLS 1.3 scheme
/// ([`TLS13_SCHEMES`]): its own choice among them when it has one (a
/// genuine signature: the identity leaves complete their handshakes),
/// else the first of them, CLAIMED by a signer that signs with the key's
/// own scheme (`client_mldsa65`: ML-DSA-65 bytes labelled Ed25519). Such a
/// signature does not verify under the claimed scheme, and neither does
/// the mismatched key's: a stage on either leaf must expect the server's
/// refusal, never a completed handshake. The public key and algorithm are
/// the key's own.
///
/// With a recorder ([`client_config_recording`]) it first records the
/// `offered` list `rustls` passes it, as passed, before any filter.
#[derive(Debug)]
struct Claiming {
    key: Arc<dyn SigningKey>,
    recorder: Option<OfferedSchemes>,
}

impl SigningKey for Claiming {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if let Some(recorder) = &self.recorder {
            recorder.record(offered);
        }
        let offered: Vec<SignatureScheme> = offered
            .iter()
            .copied()
            .filter(|scheme| TLS13_SCHEMES.contains(scheme))
            .collect();
        if let Some(signer) = self.key.choose_scheme(&offered) {
            return Some(signer);
        }
        let scheme = *offered.first()?;
        let own = self.key.choose_scheme(&OWN_SCHEMES)?;
        Some(Box::new(Claimed { scheme, own }))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.key.public_key()
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.key.algorithm()
    }
}

/// What a recording client's key was offered: one list per call of its
/// `choose_scheme`, that is one per handshake in which the server asked
/// for a certificate, each the schemes `rustls` passed on from the
/// server's CertificateRequest, in its order.
#[derive(Debug, Clone, Default)]
pub(crate) struct OfferedSchemes(Arc<std::sync::Mutex<Vec<Vec<SignatureScheme>>>>);

impl OfferedSchemes {
    fn record(&self, offered: &[SignatureScheme]) {
        self.0.lock().expect("the record").push(offered.to_vec());
    }

    /// Every list recorded so far, in order.
    pub(crate) fn lists(&self) -> Vec<Vec<SignatureScheme>> {
        self.0.lock().expect("the record").clone()
    }
}

/// A signer that names `scheme` and signs with `own`.
#[derive(Debug)]
struct Claimed {
    scheme: SignatureScheme,
    own: Box<dyn Signer>,
}

impl Signer for Claimed {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.own.sign(message)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// A TLS 1.3 client of `aws-lc-rs`'s default provider at the fixture's
/// clock, trusting `server_ca`, offering `http/1.1`, presenting
/// `presentation` (or no certificate).
pub(crate) fn client_config(
    fixture: &Fixture,
    presentation: Option<&Presentation>,
) -> Arc<ClientConfig> {
    build_client_config(fixture, presentation, &version::TLS13, None)
}

/// [`client_config`] speaking TLS 1.2 only: the same provider, clock,
/// roots, ALPN offer and presentation, and no TLS 1.3.
pub(crate) fn client_config_tls12(
    fixture: &Fixture,
    presentation: Option<&Presentation>,
) -> Arc<ClientConfig> {
    build_client_config(fixture, presentation, &version::TLS12, None)
}

/// [`client_config`] whose key records the schemes it is offered
/// ([`OfferedSchemes`]): what the server's CertificateRequest listed, once
/// `rustls` has dropped the ones TLS 1.3 forbids in a CertificateVerify.
pub(crate) fn client_config_recording(
    fixture: &Fixture,
    presentation: &Presentation,
) -> (Arc<ClientConfig>, OfferedSchemes) {
    let recorder = OfferedSchemes::default();
    let config = build_client_config(
        fixture,
        Some(presentation),
        &version::TLS13,
        Some(recorder.clone()),
    );
    (config, recorder)
}

fn build_client_config(
    fixture: &Fixture,
    presentation: Option<&Presentation>,
    protocol: &'static rustls::SupportedProtocolVersion,
    recorder: Option<OfferedSchemes>,
) -> Arc<ClientConfig> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let key = presentation.map(|presentation| {
        let signing = provider
            .key_provider
            .load_private_key(fixture.private_key(presentation.key))
            .unwrap_or_else(|_| {
                panic!(
                    "TLS fixture entry {}: the provider loads no key",
                    presentation.key
                )
            });
        Arc::new(CertifiedKey::new(
            fixture.chain(&presentation.chain),
            Arc::new(Claiming {
                key: signing,
                recorder,
            }),
        ))
    });
    let mut config = ClientConfig::builder_with_details(provider, fixture.clock())
        .with_protocol_versions(&[protocol])
        .expect("the default provider speaks the version")
        .with_root_certificates(fixture.roots(&["server_ca"]))
        .with_client_cert_resolver(Arc::new(Presenting(key)));
    config.alpn_protocols = vec![HTTP_1_1.to_vec()];
    Arc::new(config)
}

/// A TCP connection to `address` whose connect, and every read and write,
/// are bounded by `timeout`.
pub(crate) fn connect(address: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&address, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// The client's TLS stream: the handshake runs on the first exchange.
pub(crate) type TlsStream = StreamOwned<ClientConnection, TcpStream>;

/// An HTTP connection over TLS to `address` with `config`, its socket
/// bounded by `timeout` ([`connect`]).
pub(crate) fn open_tls(
    address: SocketAddr,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> io::Result<HttpConnection<TlsStream>> {
    let socket = connect(address, timeout)?;
    let name = ServerName::try_from(SERVER_NAME).expect("a DNS name");
    let connection = ClientConnection::new(config, name).map_err(io::Error::other)?;
    Ok(HttpConnection::new(StreamOwned::new(connection, socket)))
}

// ---------------------------------------------------------------------------
// HTTP/1.1, by hand

/// The bound of a response's status line and headers.
const MAX_HEAD: u64 = 64 * 1024;
/// The bound of a response body.
const MAX_BODY: u64 = 1024 * 1024;

/// A request: `Host: localhost` and, for a body, `Content-Length` are
/// written by the harness, so a stage cannot frame one differently; only a
/// [`Request::raw`] request, whose bytes are the stage's, is not framed.
#[derive(Debug, Clone)]
pub(crate) struct Request {
    method: &'static str,
    target: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    /// The bytes of a [`Request::raw`] request, sent as they are.
    raw: Option<Vec<u8>>,
}

impl Request {
    pub(crate) fn get(target: &str) -> Self {
        Self {
            method: "GET",
            target: target.to_owned(),
            headers: Vec::new(),
            body: None,
            raw: None,
        }
    }

    pub(crate) fn post(target: &str, body: Vec<u8>) -> Self {
        Self {
            method: "POST",
            body: Some(body),
            ..Self::get(target)
        }
    }

    /// A `PATCH` with `body`, framed like [`Request::post`].
    pub(crate) fn patch(target: &str, body: Vec<u8>) -> Self {
        Self {
            method: "PATCH",
            ..Self::post(target, body)
        }
    }

    /// A `DELETE` with `body`, framed like [`Request::post`].
    pub(crate) fn delete(target: &str, body: Vec<u8>) -> Self {
        Self {
            method: "DELETE",
            ..Self::post(target, body)
        }
    }

    pub(crate) fn header(mut self, name: &str, value: &str) -> Self {
        assert!(self.raw.is_none(), "a raw request takes no header: {name}");
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// The request's bytes.
    pub(crate) fn encode(&self) -> Vec<u8> {
        if let Some(raw) = &self.raw {
            return raw.clone();
        }
        assert!(
            self.target.starts_with('/') && self.target.bytes().all(|b| b.is_ascii_graphic()),
            "request target {:?}",
            self.target
        );
        let mut out = format!(
            "{} {} HTTP/1.1\r\nHost: {SERVER_NAME}\r\n",
            self.method, self.target
        );
        for (name, value) in &self.headers {
            let parsed = HeaderName::from_bytes(name.as_bytes())
                .unwrap_or_else(|_| panic!("header name {name:?}"));
            assert!(
                ![
                    header::HOST,
                    header::CONTENT_LENGTH,
                    header::TRANSFER_ENCODING
                ]
                .contains(&parsed),
                "the harness frames the request: {name}"
            );
            assert!(
                HeaderValue::from_str(value).is_ok() && !value.contains(['\r', '\n']),
                "header value of {name}"
            );
            out.push_str(&format!("{name}: {value}\r\n"));
        }
        if let Some(body) = &self.body {
            out.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        out.push_str("\r\n");
        let mut out = out.into_bytes();
        out.extend_from_slice(self.body.as_deref().unwrap_or_default());
        out
    }

    /// A request given as its raw bytes, sent exactly as given: the harness
    /// frames nothing (no `Host`, no `Content-Length`, no check of the
    /// request line or the headers), so a stage can send a request that
    /// [`Request::encode`] refuses to write, such as two `Content-Length`
    /// headers or a body without one. It takes no [`Request::header`].
    pub(crate) fn raw(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            method: "",
            raw: Some(bytes.into()),
            ..Self::get("/")
        }
    }
}

/// Why an exchange gave no answer.
#[derive(Debug)]
pub(crate) enum HttpError {
    /// The connection failed or ended before any byte of an answer: a TLS
    /// alert, a reset or an end of stream. A refused handshake shows here,
    /// on the write of the request or on the first read. A failure of the
    /// client's own validation of the server is [`HttpError::LocalCertificate`].
    Refused(io::Error),
    /// A read or write timed out: the peer hung. Never a refusal.
    TimedOut(io::Error),
    /// The client refused the SERVER's certificate (an untrusted issuer, an
    /// expired or unfit certificate): a local failure that says nothing
    /// about the server's checks of the client, so no stage may count it
    /// as a refusal of the client.
    LocalCertificate(io::Error),
    /// The connection failed after part of an answer arrived.
    Broken(io::Error),
    /// Bytes arrived that are no answer the harness reads.
    Malformed(String),
}

impl HttpError {
    fn of(error: io::Error, answer_started: bool) -> Self {
        let local = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            .is_some_and(|inner| matches!(inner, rustls::Error::InvalidCertificate(_)));
        if local {
            return Self::LocalCertificate(error);
        }
        match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Self::TimedOut(error),
            _ if answer_started => Self::Broken(error),
            _ => Self::Refused(error),
        }
    }
}

fn malformed(what: impl Into<String>) -> HttpError {
    HttpError::Malformed(what.into())
}

/// HTTP/1.1 over a blocking stream, one exchange after another on the same
/// connection (keep-alive).
pub(crate) struct HttpConnection<S> {
    reader: BufReader<S>,
}

impl<S: Read + Write> HttpConnection<S> {
    pub(crate) fn new(stream: S) -> Self {
        Self {
            reader: BufReader::new(stream),
        }
    }

    /// The underlying stream.
    pub(crate) fn stream(&self) -> &S {
        self.reader.get_ref()
    }

    /// Sends `request` and reads its one answer. Bytes already read past
    /// that answer's body are a mis-framed answer (a wrong
    /// `Content-Length`, or a second answer to one request): `Malformed`.
    /// Only the bytes buffered when the answer ends are seen; bytes still
    /// in transit then are not. [`Self::receive`] has no such check, so a
    /// caller that pipelines (`send`, `send`, `receive`, `receive`) can.
    pub(crate) fn exchange(&mut self, request: &Request) -> Result<Answer, HttpError> {
        self.send(request)?;
        let answer = self.receive()?;
        if !self.reader.buffer().is_empty() {
            return Err(malformed("bytes after the answer's body"));
        }
        Ok(answer)
    }

    pub(crate) fn send(&mut self, request: &Request) -> Result<(), HttpError> {
        let stream = self.reader.get_mut();
        stream
            .write_all(&request.encode())
            .and_then(|()| stream.flush())
            .map_err(|error| HttpError::of(error, false))
    }

    /// Reads one answer framed by `Content-Length` (none for 204 and 304).
    /// A `Transfer-Encoding` is refused, not decoded.
    pub(crate) fn receive(&mut self) -> Result<Answer, HttpError> {
        let mut budget = MAX_HEAD;
        let status_line = self.line(&mut budget, false)?;
        let status = parse_status_line(&status_line)?;
        let mut headers = HeaderMap::new();
        loop {
            let line = self.line(&mut budget, true)?;
            if line.is_empty() {
                break;
            }
            let (name, value) = parse_header_line(&line)?;
            headers.append(name, value);
        }
        if headers.contains_key(header::TRANSFER_ENCODING) {
            return Err(malformed(
                "a Transfer-Encoding: Content-Length framing only",
            ));
        }
        let length = content_length(status, &headers)?;
        let mut body = vec![0; usize::try_from(length).expect("a bounded length")];
        self.reader
            .read_exact(&mut body)
            .map_err(|error| HttpError::of(error, true))?;
        Ok(Answer {
            status,
            headers,
            body: Bytes::from(body),
        })
    }

    /// One line without its CRLF, within `budget` bytes of the head.
    fn line(&mut self, budget: &mut u64, answer_started: bool) -> Result<Vec<u8>, HttpError> {
        let mut line = Vec::new();
        let read = (&mut self.reader)
            .take(*budget)
            .read_until(b'\n', &mut line)
            .map_err(|error| HttpError::of(error, answer_started || !line.is_empty()))?;
        *budget -= u64::try_from(read).expect("a bounded read");
        if read == 0 && !answer_started {
            return Err(HttpError::Refused(io::ErrorKind::UnexpectedEof.into()));
        }
        if !line.ends_with(b"\n") {
            // The read stopped before a line feed: the bound, or the end of
            // the stream inside the head (a connection cut, not bad bytes).
            return Err(match *budget {
                0 => malformed("the head is too long"),
                _ => HttpError::Broken(io::ErrorKind::UnexpectedEof.into()),
            });
        }
        match line.strip_suffix(b"\r\n") {
            Some(content) => Ok(content.to_vec()),
            None => Err(malformed("a head line ends in a bare LF")),
        }
    }
}

/// `HTTP/1.1 DDD reason`.
fn parse_status_line(line: &[u8]) -> Result<StatusCode, HttpError> {
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .ok_or_else(|| malformed("no HTTP/1.1 status line"))?;
    let (code, reason) = rest.split_at_checked(3).unwrap_or((rest, b""));
    if code.len() != 3
        || !code.iter().all(u8::is_ascii_digit)
        || !(reason.is_empty() || reason.starts_with(b" "))
    {
        return Err(malformed("no status code"));
    }
    let status = StatusCode::from_bytes(code).map_err(|_| malformed("no status code"))?;
    if status.is_informational() {
        return Err(malformed("an informational answer"));
    }
    Ok(status)
}

/// `name: value`, the value without surrounding blanks; no folding.
fn parse_header_line(line: &[u8]) -> Result<(HeaderName, HeaderValue), HttpError> {
    let colon = line
        .iter()
        .position(|b| *b == b':')
        .ok_or_else(|| malformed("a header line without a colon"))?;
    let name = HeaderName::from_bytes(&line[..colon])
        .map_err(|_| malformed("a header name that is no token"))?;
    let value = line[colon + 1..].trim_ascii();
    let value = HeaderValue::from_bytes(value).map_err(|_| malformed("a header value"))?;
    Ok((name, value))
}

/// The body length: exactly one `Content-Length` of digits, at most
/// [`MAX_BODY`]; for 204 and 304 none, or zero.
fn content_length(status: StatusCode, headers: &HeaderMap) -> Result<u64, HttpError> {
    let values: Vec<&HeaderValue> = headers.get_all(header::CONTENT_LENGTH).iter().collect();
    let bodiless = matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED);
    let length = match values[..] {
        [] if bodiless => return Ok(0),
        [] => return Err(malformed("no Content-Length")),
        [value] if !value.is_empty() && value.as_bytes().iter().all(u8::is_ascii_digit) => value
            .to_str()
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| malformed("a Content-Length out of range"))?,
        [_] => return Err(malformed("a Content-Length that is no number")),
        _ => return Err(malformed("more than one Content-Length")),
    };
    if bodiless && length != 0 {
        return Err(malformed("a body on a bodiless status"));
    }
    if length > MAX_BODY {
        return Err(malformed("a body over the bound"));
    }
    Ok(length)
}

// ---------------------------------------------------------------------------
// Credential identities

/// The DER `SubjectPublicKeyInfo` of the entry's certificate.
pub(crate) fn spki(fixture: &Fixture, name: &str) -> SubjectPublicKeyInfoDer<'static> {
    ParsedCertificate::try_from(&fixture.certificate(name))
        .unwrap_or_else(|_| panic!("TLS fixture entry {name}: unparsable certificate"))
        .subject_public_key_info()
}

/// The canonical public identity of the leaf `name`'s key, as the server
/// derives it from the presented certificate: what a stage enrolls as the
/// credential's `public_identity`.
pub(crate) fn credential_identity(fixture: &Fixture, name: &str) -> String {
    canonical_public_identity(spki(fixture, name).as_ref())
        .unwrap_or_else(|err| panic!("TLS fixture entry {name}: no credential identity: {err}"))
}

// ---------------------------------------------------------------------------
// Instants and certificate validity

/// The Unix time of a proleptic Gregorian date and time (UTC).
fn unix_seconds(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> u64 {
    // Days from civil (H. Hinnant): March-based years.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_from_march = i64::from((month + 9) % 12);
    let day_of_year = (153 * month_from_march + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86_400 + i64::from(hour * 3600 + minute * 60 + second);
    u64::try_from(seconds).expect("an instant after 1970")
}

/// The decimal number of `digits` (ASCII digits only).
fn number(digits: &[u8]) -> u32 {
    assert!(
        !digits.is_empty() && digits.iter().all(u8::is_ascii_digit),
        "not digits: {digits:?}"
    );
    digits
        .iter()
        .fold(0, |sum, digit| sum * 10 + u32::from(digit - b'0'))
}

/// The Unix time of `YYYY-MM-DDTHH:MM:SSZ`.
fn rfc3339_seconds(text: &str) -> u64 {
    let b = text.as_bytes();
    assert!(
        b.len() == 20 && [b[4], b[7], b[10], b[13], b[16], b[19]] == *b"--T::Z",
        "not YYYY-MM-DDTHH:MM:SSZ: {text}"
    );
    unix_seconds(
        i64::from(number(&b[0..4])),
        number(&b[5..7]),
        number(&b[8..10]),
        number(&b[11..13]),
        number(&b[14..16]),
        number(&b[17..19]),
    )
}

/// The first DER element of `der`: its tag, its contents and what follows.
fn tlv(der: &[u8]) -> (u8, &[u8], &[u8]) {
    let [tag, first, rest @ ..] = der else {
        panic!("a truncated DER element");
    };
    let (length, rest) = match *first {
        short @ 0..=0x7f => (usize::from(short), rest),
        long @ 0x81..=0x84 => {
            let octets = usize::from(long & 0x7f);
            assert!(rest.len() >= octets, "a truncated DER length");
            let length = rest[..octets]
                .iter()
                .fold(0, |sum, octet| (sum << 8) | usize::from(*octet));
            (length, &rest[octets..])
        }
        _ => panic!("an unsupported DER length"),
    };
    assert!(rest.len() >= length, "a truncated DER element");
    (*tag, &rest[..length], &rest[length..])
}

/// An X.509 `Time`: UTCTime `YYMMDDHHMMSSZ` (RFC 5280: 1950 to 2049) or
/// GeneralizedTime `YYYYMMDDHHMMSSZ`.
fn der_time(tag: u8, time: &[u8]) -> u64 {
    let (year, rest) = match (tag, time.len()) {
        (0x17, 13) => {
            let two = i64::from(number(&time[..2]));
            (if two < 50 { 2000 + two } else { 1900 + two }, &time[2..])
        }
        (0x18, 15) => (i64::from(number(&time[..4])), &time[4..]),
        _ => panic!("an X.509 time of tag {tag:#04x} and length {}", time.len()),
    };
    assert_eq!(rest[10], b'Z', "an X.509 time in UTC");
    unix_seconds(
        year,
        number(&rest[0..2]),
        number(&rest[2..4]),
        number(&rest[4..6]),
        number(&rest[6..8]),
        number(&rest[8..10]),
    )
}

/// The `notBefore` and `notAfter` of a DER certificate, in Unix seconds.
fn validity(certificate: &[u8]) -> (u64, u64) {
    let (_, certificate, _) = tlv(certificate);
    let (_, tbs, _) = tlv(certificate);
    let mut rest = tbs;
    if rest.first() == Some(&0xa0) {
        rest = tlv(rest).2; // version
    }
    let rest = tlv(rest).2; // serialNumber
    let rest = tlv(rest).2; // signature
    let rest = tlv(rest).2; // issuer
    let (tag, window, _) = tlv(rest);
    assert_eq!(tag, 0x30, "the validity SEQUENCE");
    let (before_tag, before, rest) = tlv(window);
    let (after_tag, after, rest) = tlv(rest);
    assert!(rest.is_empty(), "two times in the validity");
    (der_time(before_tag, before), der_time(after_tag, after))
}

// ---------------------------------------------------------------------------
// Tests: the fixture and the entries

#[test]
fn every_entry_the_stages_use_is_one_fixture_entry_of_its_role_and_issuer() {
    let fixture = Fixture::load();
    for (index, entry) in ENTRIES.iter().enumerate() {
        let name = entry.name;
        assert!(
            ENTRIES[..index].iter().all(|other| other.name != name),
            "{name} is listed twice"
        );
        assert!(
            fixture.find(name).is_ok(),
            "{name}: {:?}",
            fixture.find(name)
        );
        assert_eq!(fixture.role(name), entry.role.as_str(), "{name}: role");
        assert_eq!(fixture.issuer(name), entry.issuer, "{name}: issuer");
        assert_eq!(
            fixture.entry(name)["is_ca"],
            entry.role == Role::Ca,
            "{name}: is_ca"
        );
        // Its issuer is a CA the stages use, so its chain can be anchored.
        assert!(
            ENTRIES
                .iter()
                .any(|ca| ca.name == entry.issuer && ca.role == Role::Ca),
            "{name}: issuer {} is not a CA of ENTRIES",
            entry.issuer
        );
        fixture.certificate(name);
        if entry.role == Role::Ca {
            assert!(
                fixture.entry(name).get("private_key").is_none(),
                "{name}: no CA key is kept"
            );
            fixture.roots(&[name]);
        } else {
            fixture.private_key(name);
            assert!(
                fixture
                    .private_key_pem(name)
                    .starts_with("-----BEGIN PRIVATE KEY-----\n"),
                "{name}: one PKCS#8 section"
            );
        }
    }
    // Every name in the file is unique across both lists, so no lookup of
    // any entry (used here or not) is ambiguous.
    for list in ["certificates", "key_files"] {
        for listed in fixture.list(list) {
            let name = listed["name"].as_str().expect("a name");
            assert!(
                fixture.find(name).is_ok(),
                "{name}: {:?}",
                fixture.find(name)
            );
        }
    }
}

#[test]
fn the_fixture_clock_is_its_clock_unix() {
    let fixture = Fixture::load();
    // Known answers for the date arithmetic the checks below use.
    assert_eq!(rfc3339_seconds("1970-01-01T00:00:00Z"), 0);
    assert_eq!(rfc3339_seconds("2000-03-01T00:00:00Z"), 951_868_800);
    assert_eq!(rfc3339_seconds(VALID_FROM), 1_767_225_600);
    assert_eq!(rfc3339_seconds(EXPIRED_AFTER), 1_769_904_000);
    assert_eq!(rfc3339_seconds(VALID_UNTIL), 4_922_899_200);
    assert_eq!(fixture.clock_unix(), 1_780_272_000);
    assert_eq!(
        rfc3339_seconds(fixture.envelope_text("clock")),
        fixture.clock_unix()
    );
    assert_eq!(
        fixture.clock().current_time(),
        Some(at(fixture.clock_unix()))
    );
}

/// The message of the panic `run` raises.
fn panic_message(run: impl FnOnce() + std::panic::UnwindSafe) -> String {
    let payload = std::panic::catch_unwind(run).expect_err("a panic");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&str>()
                .map(|text| (*text).to_owned())
        })
        .expect("a text panic")
}

#[test]
fn a_lookup_needs_exactly_one_entry_of_the_name() {
    let fixture = Fixture::from_json(serde_json::json!({
        "fixture_version": 1,
        "kind": "tls_test_certificates",
        "certificates": [
            {"name": "once", "certificate": "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"},
            {"name": "twice"},
            {"name": "twice"},
            {"name": "across"},
        ],
        "key_files": [{"name": "across"}, {"name": "key_only"}],
    }));
    assert_eq!(
        fixture.find("once").map(|entry| &entry["name"]),
        Ok(&Value::from("once"))
    );
    assert!(fixture.find("key_only").is_ok());
    assert_eq!(fixture.find("absent"), Err(Lookup::Missing));
    assert_eq!(fixture.find("twice"), Err(Lookup::Ambiguous(2)));
    assert_eq!(fixture.find("across"), Err(Lookup::Ambiguous(2)));
    // No accessor picks one of several, and a message names the entry, not
    // its PEM text.
    assert_eq!(
        panic_message(|| {
            fixture.certificate("twice");
        }),
        "TLS fixture entry twice: Ambiguous(2)"
    );
    assert_eq!(
        panic_message(|| {
            fixture.role("absent");
        }),
        "TLS fixture entry absent: Missing"
    );
    let message = panic_message(|| {
        fixture.certificate("once");
    });
    assert_eq!(message, "TLS fixture entry once: unreadable certificate");
    // The envelope is checked before any lookup.
    let message = panic_message(|| {
        Fixture::from_json(serde_json::json!({"fixture_version": 1, "kind": "other"}));
    });
    assert!(message.contains("the TLS fixture's kind"), "{message}");
}

#[test]
fn the_windows_the_stages_rely_on_are_in_the_certificates() {
    let fixture = Fixture::load();
    for entry in ENTRIES {
        let name = entry.name;
        let (from, until) = entry.window.bounds();
        assert_eq!(fixture.text(name, "not_before"), from, "{name}: not_before");
        assert_eq!(fixture.text(name, "not_after"), until, "{name}: not_after");
        assert_eq!(
            validity(fixture.certificate(name).as_ref()),
            (rfc3339_seconds(from), rfc3339_seconds(until)),
            "{name}: the certificate's own validity"
        );
    }
    let expired: Vec<&str> = ENTRIES
        .iter()
        .filter(|entry| entry.window == Window::Expired)
        .map(|entry| entry.name)
        .collect();
    assert_eq!(expired, ["client_expired"]);
    assert!(
        rfc3339_seconds(EXPIRED_AFTER) < Fixture::load().clock_unix(),
        "client_expired is expired at the fixture's clock"
    );
}

/// What a verifier said of a chain at an instant.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Valid,
    NotYetValid,
    Expired,
    Other(String),
}

fn verdict(result: Result<(), rustls::Error>) -> Verdict {
    use rustls::CertificateError as E;
    match result {
        Ok(()) => Verdict::Valid,
        Err(rustls::Error::InvalidCertificate(E::NotValidYet | E::NotValidYetContext { .. })) => {
            Verdict::NotYetValid
        }
        Err(rustls::Error::InvalidCertificate(E::Expired | E::ExpiredContext { .. })) => {
            Verdict::Expired
        }
        Err(other) => Verdict::Other(format!("{other:?}")),
    }
}

/// The verdict on the client chain `presentation` under the CA `root` at
/// `seconds`, by the default provider's WebPKI client verifier.
fn client_verdict(
    fixture: &Fixture,
    presentation: &Presentation,
    root: &str,
    seconds: u64,
) -> Verdict {
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(fixture.roots(&[root])),
        Arc::new(aws_lc_rs::default_provider()),
    )
    .build()
    .expect("a client verifier");
    let chain = fixture.chain(&presentation.chain);
    verdict(
        rustls::server::danger::ClientCertVerifier::verify_client_cert(
            verifier.as_ref(),
            &chain[0],
            &chain[1..],
            at(seconds),
        )
        .map(|_| ()),
    )
}

fn server_verdict(fixture: &Fixture, seconds: u64) -> Verdict {
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(fixture.roots(&["server_ca"])),
        Arc::new(aws_lc_rs::default_provider()),
    )
    .build()
    .expect("a server verifier");
    verdict(
        rustls::client::danger::ServerCertVerifier::verify_server_cert(
            verifier.as_ref(),
            &fixture.certificate("server_localhost"),
            &[],
            &ServerName::try_from(SERVER_NAME).expect("a DNS name"),
            &[],
            at(seconds),
        )
        .map(|_| ()),
    )
}

/// How each client leaf of [`ENTRIES`] is presented, and under which CA
/// it verifies (the cross leaf once through each intermediate).
fn client_chains() -> Vec<(Presentation, &'static str)> {
    let mut chains = Vec::new();
    for entry in ENTRIES.iter().filter(|entry| entry.role == Role::Client) {
        if entry.name == "client_cross_leaf" {
            chains.push((
                Presentation::leaf(entry.name).with_intermediate("client_cross_ca"),
                "cross_root_a",
            ));
            chains.push((
                Presentation::leaf(entry.name).with_intermediate("client_cross_ca_by_b"),
                "cross_root_b",
            ));
        } else {
            chains.push((Presentation::leaf(entry.name), entry.issuer));
        }
    }
    chains
}

#[test]
fn the_entries_verify_inside_their_windows_only() {
    let fixture = Fixture::load();
    let clock = fixture.clock_unix();
    let from = rfc3339_seconds(VALID_FROM);
    let until = rfc3339_seconds(VALID_UNTIL);
    let expired_after = rfc3339_seconds(EXPIRED_AFTER);
    let century = [
        (from - 1, Verdict::NotYetValid),
        (from, Verdict::Valid),
        (clock, Verdict::Valid),
        (until, Verdict::Valid),
        (until + 1, Verdict::Expired),
    ];
    let expired = [
        (from - 1, Verdict::NotYetValid),
        (from, Verdict::Valid),
        (expired_after, Verdict::Valid),
        (expired_after + 1, Verdict::Expired),
        (clock, Verdict::Expired),
    ];
    for (presentation, root) in client_chains() {
        let name = presentation.key;
        let window = ENTRIES
            .iter()
            .find(|entry| entry.name == name)
            .expect("an entry")
            .window;
        let expected = match window {
            Window::Century => &century,
            Window::Expired => &expired,
        };
        for (seconds, verdict) in expected {
            assert_eq!(
                &client_verdict(&fixture, &presentation, root, *seconds),
                verdict,
                "{:?} under {root} at {seconds}",
                presentation.chain
            );
        }
    }
    for (seconds, verdict) in &century {
        assert_eq!(
            &server_verdict(&fixture, *seconds),
            verdict,
            "server_localhost at {seconds}"
        );
    }
}

// ---------------------------------------------------------------------------
// Tests: the client and the identities

#[test]
fn the_client_config_presents_each_client_leaf_as_given() {
    let fixture = Fixture::load();
    for (presentation, _) in client_chains() {
        let name = presentation.key;
        let config = client_config(&fixture, Some(&presentation));
        assert_eq!(config.alpn_protocols, [HTTP_1_1.to_vec()], "{name}");
        assert_eq!(
            config.time_provider.current_time(),
            Some(at(fixture.clock_unix())),
            "{name}: the configured clock is the fixture's"
        );
        let resolver = &config.client_auth_cert_resolver;
        assert!(resolver.has_certs(), "{name}");
        let presented = resolver.resolve(&[], &[]).expect("a certificate");
        assert_eq!(presented.cert, fixture.chain(&presentation.chain), "{name}");
        // The key is presented whether or not it matches the leaf.
        let matched = presented.keys_match();
        if name == "client_ed25519_mismatched_key" {
            assert!(
                matches!(
                    matched,
                    Err(rustls::Error::InconsistentKeys(
                        rustls::InconsistentKeys::KeyMismatch
                    ))
                ),
                "{name}: {matched:?}"
            );
        } else {
            assert!(matched.is_ok(), "{name}: {matched:?}");
        }
    }
    let anonymous = client_config(&fixture, None);
    assert!(!anonymous.client_auth_cert_resolver.has_certs());
    assert!(
        anonymous
            .client_auth_cert_resolver
            .resolve(&[], &[])
            .is_none()
    );
}

/// Every presentation's key gives a signer for one of the seven TLS 1.3
/// schemes of the listener's ten, offered as the listener offers them
/// (all ten, and the seven `rustls` passes on), so `rustls` sends every
/// chain: a key with a scheme of its own among them signs genuinely with
/// it, and the ML-DSA key claims the first offered (Ed25519). Mutant "the
/// plain key" (the provider's key in the `CertifiedKey` without
/// [`Claiming`]): `client_mldsa65` gets no signer, which fails this test.
#[test]
fn every_presentation_gets_a_signer_of_a_tls13_listener_scheme() {
    assert_eq!(
        TLS13_SCHEMES.to_vec(),
        LISTENER_SCHEMES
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
    let fixture = Fixture::load();
    let provider = aws_lc_rs::default_provider();
    for (presentation, _) in client_chains() {
        let name = presentation.key;
        let config = client_config(&fixture, Some(&presentation));
        let presented = config
            .client_auth_cert_resolver
            .resolve(&[], &TLS13_SCHEMES)
            .expect("a certificate");
        let plain = provider
            .key_provider
            .load_private_key(fixture.private_key(name))
            .expect("the provider loads the key");
        for offered in [&LISTENER_SCHEMES[..], &TLS13_SCHEMES[..]] {
            let signer = presented
                .key
                .choose_scheme(offered)
                .unwrap_or_else(|| panic!("{name}: no signer"));
            let scheme = signer.scheme();
            assert!(TLS13_SCHEMES.contains(&scheme), "{name}: {scheme:?}");
            let own = plain.choose_scheme(&TLS13_SCHEMES).map(|own| own.scheme());
            if name == "client_mldsa65" {
                assert_eq!(own, None, "{name}: the key has none of its own");
                assert_eq!(scheme, SignatureScheme::ED25519, "{name}: claimed");
            } else {
                assert_eq!(Some(scheme), own, "{name}: its own scheme");
            }
        }
        // Its public key is still the key's own.
        assert_eq!(presented.key.public_key(), plain.public_key(), "{name}");
        assert_eq!(presented.key.algorithm(), plain.algorithm(), "{name}");
    }
}

#[test]
fn the_credential_identity_is_the_leaf_keys_canonical_identity() {
    let fixture = Fixture::load();
    // Every leaf a stage enrolls, checked against the workstation's own
    // copy of the derivation.
    let enrolled = [
        "client_ed25519",
        "client_p256",
        "client_ca2_ed25519",
        "client_cross_leaf",
        "client_rsa_ca_ed25519",
        "client_p384_ca_p256",
        "client_rsa_ca_p256",
        "client_p384_ca_ed25519",
    ];
    let mut identities = Vec::new();
    for name in enrolled {
        let identity = credential_identity(&fixture, name);
        assert_eq!(
            Ok(identity.clone()),
            skyoauth_operator::identity::public_identity_of_spki(spki(&fixture, name).as_ref())
                .map_err(|err| err.to_string()),
            "{name}"
        );
        assert!(!identities.contains(&identity), "{name}: a repeated key");
        identities.push(identity);
    }
    // The identity is the certificate's key, not the key file's: the
    // mismatched entry carries `client_ed25519`'s certificate.
    assert_eq!(
        credential_identity(&fixture, "client_ed25519_mismatched_key"),
        credential_identity(&fixture, "client_ed25519")
    );
    // The leaves whose key is no identity form have none.
    for name in [
        "client_p384",
        "client_rsa2048",
        "client_p521",
        "client_rsa8192",
        "client_mldsa65",
    ] {
        assert!(
            canonical_public_identity(spki(&fixture, name).as_ref()).is_err(),
            "{name}"
        );
    }
}

// ---------------------------------------------------------------------------
// Tests: HTTP/1.1

/// A stream that reads `input` and records what is written; each flush
/// (the end of a request) first makes the next of `answers` readable, as
/// a server answers a request only once it has it.
struct Scripted {
    input: io::Cursor<Vec<u8>>,
    answers: std::collections::VecDeque<Vec<u8>>,
    output: Vec<u8>,
}

impl Scripted {
    fn connection(input: &[u8]) -> HttpConnection<Self> {
        HttpConnection::new(Self {
            input: io::Cursor::new(input.to_vec()),
            answers: std::collections::VecDeque::new(),
            output: Vec::new(),
        })
    }

    /// A connection that reads `answers[n]` after the `n`th request.
    fn answering(answers: &[&[u8]]) -> HttpConnection<Self> {
        HttpConnection::new(Self {
            input: io::Cursor::new(Vec::new()),
            answers: answers.iter().map(|answer| answer.to_vec()).collect(),
            output: Vec::new(),
        })
    }
}

impl Read for Scripted {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Scripted {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(answer) = self.answers.pop_front() {
            self.input.get_mut().extend_from_slice(&answer);
        }
        Ok(())
    }
}

/// A stream that reads `input`, then fails every further read with `kind`.
struct Cut {
    input: io::Cursor<Vec<u8>>,
    kind: io::ErrorKind,
}

impl Read for Cut {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.input.read(buf)? {
            0 => Err(self.kind.into()),
            read => Ok(read),
        }
    }
}

impl Write for Cut {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A stream whose every read and write fails with `kind`.
struct Failing(io::ErrorKind);

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(self.0.into())
    }
}

impl Write for Failing {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(self.0.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(self.0.into())
    }
}

#[test]
fn requests_are_framed_by_the_harness() {
    let get = Request::get("/v1/admin/operators?limit=2")
        .header("Authorization", "Bearer adm_first")
        .header("X-Client-Cert", "forged");
    assert_eq!(
        get.encode(),
        b"GET /v1/admin/operators?limit=2 HTTP/1.1\r\nHost: localhost\r\n\
          Authorization: Bearer adm_first\r\nX-Client-Cert: forged\r\n\r\n"
    );
    let post = Request::post("/v1/admin/tenants", b"{}".to_vec())
        .header("Content-Type", "application/json");
    assert_eq!(
        post.encode(),
        b"POST /v1/admin/tenants HTTP/1.1\r\nHost: localhost\r\n\
          Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
    );
    let patch = Request::patch("/v1/admin/policy", b"{\"a\":1}".to_vec())
        .header("Content-Type", "application/json");
    assert_eq!(
        patch.encode(),
        b"PATCH /v1/admin/policy HTTP/1.1\r\nHost: localhost\r\n\
          Content-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}"
    );
    for (name, value) in [
        ("Host", "elsewhere"),
        ("content-length", "0"),
        ("Transfer-Encoding", "chunked"),
        ("X-Split", "a\r\nX-Smuggled: b"),
        ("Bad Name", "v"),
    ] {
        let request = Request::get("/").header(name, value);
        let message = panic_message(move || {
            request.encode();
        });
        assert!(message.contains(name), "{name}: {message}");
    }
    // The target starts with `/` and is ASCII graphic: no blank, CR or LF
    // can split the request line.
    for target in [
        "v1/admin/operators",
        "",
        "/v1/admin operators",
        "/v1\r\nX-Smuggled: b",
        "/v1\n",
        "/v1\r",
        "/v1/é",
    ] {
        let request = Request::get(target);
        let message = panic_message(move || {
            request.encode();
        });
        assert_eq!(message, format!("request target {target:?}"));
    }
}

/// A raw request is sent byte for byte as given, framed by nothing: no
/// `Host` or `Content-Length` added, and none of the checks of
/// [`Request::encode`] (two `Content-Length`s, a `Transfer-Encoding`, a
/// body with no length, a bare LF, a target that is no path), and no
/// header can be added to it. Its answer is read as any other: the
/// exchange writes exactly its bytes and reads the one answer. Mutant
/// "raw framed as a GET" (the early return of `encode` deleted): every
/// equality fails.
#[test]
fn a_raw_request_is_sent_as_given() {
    let cases: [&[u8]; 5] = [
        b"PATCH /p HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\r\n",
        b"PATCH /p HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}",
        b"POST /p HTTP/1.1\r\nHost: localhost\r\n\r\n{\"a\":1}",
        b"POST /p HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"GET p\nHTTP/1.1\n\n",
    ];
    for bytes in cases {
        let request = Request::raw(bytes);
        assert_eq!(
            request.encode(),
            bytes,
            "{:?}",
            String::from_utf8_lossy(bytes)
        );
        let mut connection =
            Scripted::answering(&[b"HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\n\r\n{}"]);
        let answer = connection.exchange(&request).expect("an answer");
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert_eq!(connection.stream().output, bytes);
    }
    let message = panic_message(|| {
        let _ = Request::raw(b"GET / HTTP/1.1\r\n\r\n".to_vec()).header("X-One", "1");
    });
    assert_eq!(message, "a raw request takes no header: X-One");
}

#[test]
fn answers_are_read_by_content_length_on_a_kept_alive_connection() {
    let mut connection = Scripted::answering(&[
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 7\r\n\r\n{\"a\":1}",
        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nX-Two: a\r\nx-two:  b \r\n\r\n{}",
    ]);
    let first = connection
        .exchange(&Request::get("/one"))
        .expect("an answer");
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(
        first.header(header::CONTENT_TYPE).as_deref(),
        Some("application/json")
    );
    assert_eq!(first.header(header::CONTENT_LENGTH).as_deref(), Some("7"));
    assert_eq!(&first.body[..], b"{\"a\":1}");
    let second = connection
        .exchange(&Request::get("/two"))
        .expect("an answer");
    assert_eq!(second.status, StatusCode::UNAUTHORIZED);
    let two: Vec<&HeaderValue> = second.headers.get_all("x-two").iter().collect();
    assert_eq!(two, ["a", "b"]);
    assert_eq!(&second.body[..], b"{}");
    assert_eq!(
        connection.stream().output,
        b"GET /one HTTP/1.1\r\nHost: localhost\r\n\r\nGET /two HTTP/1.1\r\nHost: localhost\r\n\r\n"
    );
    // Nothing more: the next read ends before an answer.
    assert!(matches!(connection.receive(), Err(HttpError::Refused(_))));
    let mut no_content = Scripted::connection(b"HTTP/1.1 204 No Content\r\n\r\n");
    let answer = no_content.receive().expect("an answer");
    assert_eq!(
        (answer.status, answer.body.len()),
        (StatusCode::NO_CONTENT, 0)
    );
    // A body of exactly the bound is read whole.
    let bound = usize::try_from(MAX_BODY).unwrap();
    let mut input = format!("HTTP/1.1 200 OK\r\nContent-Length: {bound}\r\n\r\n").into_bytes();
    input.resize(input.len() + bound, b'x');
    let answer = Scripted::answering(&[&input])
        .exchange(&Request::get("/"))
        .expect("an answer");
    assert_eq!(answer.body.len(), bound);
    assert!(answer.body.iter().all(|byte| *byte == b'x'));
}

/// One request's answer is all an exchange may read: bytes after its body
/// (a second answer, or a body longer than its `Content-Length`) are
/// mis-framing. `receive` alone leaves them for the next `receive`, so a
/// caller may pipeline. Mutant "no leftover check" (the buffer check of
/// `exchange` deleted): both exchanges return `Ok`, which fails this test.
#[test]
fn bytes_after_an_exchanges_answer_are_malformed() {
    for input in [
        &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}}"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    ] {
        let result = Scripted::answering(&[input]).exchange(&Request::get("/"));
        assert!(
            matches!(
                &result,
                Err(HttpError::Malformed(message)) if message == "bytes after the answer's body"
            ),
            "{:?}: {result:?}",
            String::from_utf8_lossy(input)
        );
    }
    // Pipelined: two requests, then their two answers, read one by one.
    let mut pipelined = Scripted::connection(
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\naHTTP/1.1 204 No Content\r\n\r\n",
    );
    pipelined.send(&Request::get("/one")).expect("sent");
    pipelined.send(&Request::get("/two")).expect("sent");
    assert_eq!(&pipelined.receive().expect("an answer").body[..], b"a");
    assert_eq!(
        pipelined.receive().expect("an answer").status,
        StatusCode::NO_CONTENT
    );
}

#[test]
fn answers_the_harness_cannot_frame_are_malformed() {
    // The message names the reason, for the inputs it is easy to mistake.
    for (input, reason) in [
        (
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"[..],
            "a Transfer-Encoding: Content-Length framing only",
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            "a Transfer-Encoding: Content-Length framing only",
        ),
        (b"HTTP/1.1 100 Continue\r\n\r\n", "an informational answer"),
        (
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            "an informational answer",
        ),
        (
            b"HTTP/1.1 200 OK\nContent-Length: 0\n\n",
            "a head line ends in a bare LF",
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\n\r\n",
            "a head line ends in a bare LF",
        ),
    ] {
        let result = Scripted::connection(input).receive();
        assert!(
            matches!(&result, Err(HttpError::Malformed(message)) if message == reason),
            "{:?}: {result:?}",
            String::from_utf8_lossy(input)
        );
    }
    for input in [
        &b"HTTP/1.1 200 OK\r\n\r\n{}"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nContent-Length: 2\r\n\r\n{}",
        b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n folded: value\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
    ] {
        let result = Scripted::connection(input).receive();
        assert!(
            matches!(result, Err(HttpError::Malformed(_))),
            "{:?}: {result:?}",
            String::from_utf8_lossy(input)
        );
    }
    let mut long = b"HTTP/1.1 200 OK\r\nX-Long: ".to_vec();
    long.resize(usize::try_from(MAX_HEAD).unwrap() + 10, b'a');
    assert!(matches!(
        Scripted::connection(&long).receive(),
        Err(HttpError::Malformed(message)) if message == "the head is too long"
    ));
}

#[test]
fn a_failure_is_a_refusal_only_before_any_byte_of_an_answer() {
    assert!(matches!(
        Scripted::connection(b"").receive(),
        Err(HttpError::Refused(error)) if error.kind() == io::ErrorKind::UnexpectedEof
    ));
    for kind in [io::ErrorKind::ConnectionReset, io::ErrorKind::InvalidData] {
        let mut connection = HttpConnection::new(Failing(kind));
        assert!(matches!(
            connection.send(&Request::get("/")),
            Err(HttpError::Refused(_))
        ));
        assert!(matches!(connection.receive(), Err(HttpError::Refused(_))));
    }
    // A timeout is a hung peer, never a refusal.
    for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut] {
        let mut connection = HttpConnection::new(Failing(kind));
        assert!(matches!(
            connection.send(&Request::get("/")),
            Err(HttpError::TimedOut(error)) if error.kind() == kind
        ));
        assert!(matches!(
            connection.receive(),
            Err(HttpError::TimedOut(error)) if error.kind() == kind
        ));
    }
    // An answer cut in its body broke the connection after it started.
    assert!(matches!(
        Scripted::connection(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n{}").receive(),
        Err(HttpError::Broken(error)) if error.kind() == io::ErrorKind::UnexpectedEof
    ));
    // So did one cut in its head, by an end of stream: inside the status
    // line, inside a header line, or between lines before the blank one.
    // Mutant "a cut head is malformed" (the `Broken` of `line` for bytes
    // without a line feed under the bound made `Malformed`): fails here.
    for input in [
        &b"HTTP/1.1 2"[..],
        b"HTTP/1.1 200 OK\r",
        b"HTTP/1.1 200 OK\r\nContent-Len",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n",
    ] {
        let result = Scripted::connection(input).receive();
        assert!(
            matches!(
                &result,
                Err(HttpError::Broken(error)) if error.kind() == io::ErrorKind::UnexpectedEof
            ),
            "{:?}: {result:?}",
            String::from_utf8_lossy(input)
        );
    }
    // Or by an I/O error after part of the status line.
    for kind in [io::ErrorKind::ConnectionReset, io::ErrorKind::InvalidData] {
        let mut connection = HttpConnection::new(Cut {
            input: io::Cursor::new(b"HTTP/1.1 2".to_vec()),
            kind,
        });
        assert!(matches!(
            connection.receive(),
            Err(HttpError::Broken(error)) if error.kind() == kind
        ));
    }
}

// ---------------------------------------------------------------------------
// Tests: sockets (a loopback listener in the test, no server)

fn listener() -> (std::net::TcpListener, SocketAddr) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
    let address = listener.local_addr().expect("its address");
    (listener, address)
}

#[test]
fn every_socket_has_a_read_and_a_write_timeout() {
    let (_listener, address) = listener();
    let socket = connect(address, IO_TIMEOUT).expect("a connection");
    assert_eq!(socket.read_timeout().unwrap(), Some(IO_TIMEOUT));
    assert_eq!(socket.write_timeout().unwrap(), Some(IO_TIMEOUT));
    let fixture = Fixture::load();
    let tls = open_tls(address, client_config(&fixture, None), IO_TIMEOUT).expect("a connection");
    assert_eq!(tls.stream().sock.read_timeout().unwrap(), Some(IO_TIMEOUT));
    assert_eq!(tls.stream().sock.write_timeout().unwrap(), Some(IO_TIMEOUT));
}

#[test]
fn a_peer_that_closes_before_the_handshake_is_a_refusal() {
    let (listener, address) = listener();
    let fixture = Fixture::load();
    let presentation = Presentation::leaf("client_ed25519");
    let mut tls = open_tls(
        address,
        client_config(&fixture, Some(&presentation)),
        IO_TIMEOUT,
    )
    .expect("a connection");
    // The kernel completed the connection; accepting and dropping it
    // closes it before the client's first byte is read.
    drop(listener.accept().expect("the connection"));
    let result = tls.exchange(&Request::get("/v1/admin/operators"));
    assert!(matches!(result, Err(HttpError::Refused(_))), "{result:?}");
}

#[test]
fn a_peer_that_never_answers_times_out_and_is_no_refusal() {
    let (listener, address) = listener();
    let fixture = Fixture::load();
    // A short bound: the read below must end by it, not by any reply.
    let bound = Duration::from_millis(200);
    let mut tls = open_tls(address, client_config(&fixture, None), bound).expect("a connection");
    let (_held, _) = listener.accept().expect("the connection");
    let result = tls.exchange(&Request::get("/v1/admin/operators"));
    assert!(matches!(result, Err(HttpError::TimedOut(_))), "{result:?}");
}

#[test]
fn a_client_that_distrusts_the_server_is_no_refusal_of_the_client() {
    let fixture = Fixture::load();
    // A server that presents a certificate `server_ca` did not issue
    // (`client_unrelated_ca`'s leaf, from `unrelated_ca`).
    let provider = Arc::new(aws_lc_rs::default_provider());
    let server = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&version::TLS13])
            .expect("the default provider speaks TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(
                fixture.chain(&["client_unrelated_ca"]),
                fixture.private_key("client_unrelated_ca"),
            )
            .expect("a server certificate"),
    );
    let (listener, address) = listener();
    let handle = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("the connection");
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("a timeout");
        socket
            .set_write_timeout(Some(Duration::from_secs(10)))
            .expect("a timeout");
        let mut connection = ServerConnection::new(server).expect("a server connection");
        // The client aborts the handshake; the outcome here is not checked.
        while connection.is_handshaking() && connection.complete_io(&mut socket).is_ok() {}
    });
    let mut tls =
        open_tls(address, client_config(&fixture, None), IO_TIMEOUT).expect("a connection");
    let result = tls.exchange(&Request::get("/v1/admin/operators"));
    let Err(HttpError::LocalCertificate(error)) = &result else {
        panic!("{result:?}");
    };
    let inner = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    assert!(
        matches!(inner, Some(rustls::Error::InvalidCertificate(_))),
        "{error:?}"
    );
    drop(tls);
    handle.join().expect("the server thread");
}

// ---------------------------------------------------------------------------
// Tests: real handshakes (an in-process `rustls` server, not the listener)

/// How an in-process server's one connection ended.
#[derive(Debug)]
enum Served {
    /// The handshake completed and a request's head was answered 204.
    Answered,
    /// The handshake failed with this error (its alert sent).
    Failed(rustls::Error),
}

/// A loopback server thread for one connection with `config`, its socket
/// bounded by a read and a write timeout. After the answer, or the
/// handshake's failure (whose alert `rustls` sends before it returns the
/// error), it shuts its write side and reads until the client closes: the
/// client reads all it was sent and never meets a reset.
fn serve_one(config: Arc<ServerConfig>) -> (SocketAddr, std::thread::JoinHandle<Served>) {
    let (listener, address) = listener();
    let handle = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("the connection");
        let bound = Some(Duration::from_secs(10));
        socket.set_read_timeout(bound).expect("a timeout");
        socket.set_write_timeout(bound).expect("a timeout");
        let mut connection = ServerConnection::new(config).expect("a server connection");
        let mut served = Served::Answered;
        while connection.is_handshaking() {
            if let Err(error) = connection.complete_io(&mut socket) {
                served = Served::Failed(
                    error
                        .get_ref()
                        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
                        .cloned()
                        .unwrap_or_else(|| panic!("the server's socket failed: {error}")),
                );
                break;
            }
        }
        if let Served::Answered = served {
            let mut stream = rustls::Stream::new(&mut connection, &mut socket);
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).expect("the request's head");
                head.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .and_then(|()| stream.flush())
                .expect("the answer");
        }
        socket
            .shutdown(std::net::Shutdown::Write)
            .expect("a shutdown");
        // The client's close ends this; its bytes are not checked.
        let _ = socket.read_to_end(&mut Vec::new());
        served
    });
    (address, handle)
}

/// The alert the server sent, from a refused exchange.
pub(crate) fn alert_of(result: &Result<Answer, HttpError>) -> rustls::AlertDescription {
    let Err(HttpError::Refused(error)) = result else {
        panic!("no refusal: {result:?}");
    };
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::AlertReceived(alert)) => *alert,
        _ => panic!("no alert: {error:?}"),
    }
}

/// A server of `server_localhost` (under `server_ca`) offering `versions`
/// and `http/1.1`, with `client_auth`'s verifier, or none.
fn in_process_server(
    fixture: &Fixture,
    versions: &[&'static rustls::SupportedProtocolVersion],
    client_auth: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
) -> Arc<ServerConfig> {
    let builder = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(versions)
        .expect("the default provider speaks these versions");
    let builder = match client_auth {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder
        .with_single_cert(
            fixture.chain(&["server_localhost", "server_ca"]),
            fixture.private_key("server_localhost"),
        )
        .expect("a server certificate");
    config.alpn_protocols = vec![HTTP_1_1.to_vec()];
    Arc::new(config)
}

/// The client trusts `server_ca` (it completes a handshake with a server
/// of `server_localhost` and reads its answer, on TLS 1.3 and `http/1.1`,
/// though the server also speaks TLS 1.2), and speaks TLS 1.3 only: a
/// TLS 1.2-only server refuses its ClientHello with a `protocol_version`
/// alert, a refusal by the server.
#[test]
fn the_client_speaks_tls_1_3_only_and_trusts_server_ca() {
    let fixture = Fixture::load();
    let (address, handle) = serve_one(in_process_server(
        &fixture,
        &[&version::TLS13, &version::TLS12],
        None,
    ));
    let mut tls =
        open_tls(address, client_config(&fixture, None), IO_TIMEOUT).expect("a connection");
    let answer = tls.exchange(&Request::get("/")).expect("an answer");
    assert_eq!(answer.status, StatusCode::NO_CONTENT);
    assert_eq!(
        tls.stream().conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(tls.stream().conn.alpn_protocol(), Some(HTTP_1_1));
    drop(tls);
    let served = handle.join().expect("the server thread");
    assert!(matches!(served, Served::Answered), "{served:?}");

    let (address, handle) = serve_one(in_process_server(&fixture, &[&version::TLS12], None));
    let mut tls =
        open_tls(address, client_config(&fixture, None), IO_TIMEOUT).expect("a connection");
    let result = tls.exchange(&Request::get("/"));
    assert_eq!(alert_of(&result), rustls::AlertDescription::ProtocolVersion);
    drop(tls);
    let served = handle.join().expect("the server thread");
    assert!(
        matches!(served, Served::Failed(rustls::Error::PeerIncompatible(_))),
        "{served:?}"
    );
}

/// A WebPKI client verifier of the default provider over the stages'
/// client CAs, client authentication required, whose CertificateRequest
/// lists `schemes` (the listener's, [`LISTENER_SCHEMES`], no ML-DSA, unless
/// a test says otherwise) and which records every chain it is asked to
/// verify.
#[derive(Debug)]
struct Recording {
    inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    schemes: Vec<SignatureScheme>,
    seen: std::sync::Mutex<Vec<Vec<CertificateDer<'static>>>>,
}

impl Recording {
    /// Over `client_ca` and `client_ca_2`, listing `schemes`.
    fn new(fixture: &Fixture, schemes: &[SignatureScheme]) -> Self {
        Self {
            inner: rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(fixture.roots(&["client_ca", "client_ca_2"])),
                Arc::new(aws_lc_rs::default_provider()),
            )
            .build()
            .expect("a client verifier"),
            schemes: schemes.to_vec(),
            seen: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl rustls::server::danger::ClientCertVerifier for Recording {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        let chain = std::iter::once(end_entity)
            .chain(intermediates)
            .map(|certificate| certificate.clone().into_owned())
            .collect();
        self.seen.lock().expect("the record").push(chain);
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// Real refusals by a server that requires a client certificate under
/// `client_ca` or `client_ca_2` reach the client as [`HttpError::Refused`]
/// with the server's alert: an unknown issuer (`client_unrelated_ca`) as
/// `unknown_ca`, a key that does not match the leaf as `decrypt_error`.
/// Every leaf reaches the server's certificate check: the ML-DSA leaf too
/// (its signer claims Ed25519), whose chain this plain WebPKI verifier
/// accepts (it has no leaf rule; the listener's refuses the leaf here)
/// and whose CertificateVerify, ML-DSA bytes under the Ed25519 label, it
/// then refuses as an Ed25519 signature on an ML-DSA-65 key
/// (`decrypt_error`). The identity leaves under either CA are answered
/// (the signer's genuine signatures). Mutant "the plain key" (no
/// [`Claiming`]): `client_mldsa65` sends no certificate, the server sees
/// no chain and reports `NoCertificatesPresented` with
/// `certificate_required`, which fails this test.
#[test]
fn real_refusals_of_the_client_are_refusals() {
    use rustls::{AlertDescription as Alert, CertificateError, Error};
    let fixture = Fixture::load();
    let cases: [(&str, Option<(Alert, Error)>); 5] = [
        ("client_ed25519", None),
        ("client_ca2_ed25519", None),
        (
            "client_unrelated_ca",
            Some((
                Alert::UnknownCA,
                Error::InvalidCertificate(CertificateError::UnknownIssuer),
            )),
        ),
        (
            "client_ed25519_mismatched_key",
            Some((
                Alert::DecryptError,
                Error::InvalidCertificate(CertificateError::BadSignature),
            )),
        ),
        (
            "client_mldsa65",
            Some((
                Alert::DecryptError,
                Error::InvalidCertificate(
                    CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext {
                        // id-Ed25519, the claimed scheme's algorithm.
                        signature_algorithm_id: vec![0x06, 0x03, 0x2b, 0x65, 0x70],
                        // id-ml-dsa-65, the leaf's key.
                        public_key_algorithm_id: vec![
                            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
                        ],
                    },
                ),
            )),
        ),
    ];
    for (name, refusal) in cases {
        let recording = Arc::new(Recording::new(&fixture, &LISTENER_SCHEMES));
        let (address, handle) = serve_one(in_process_server(
            &fixture,
            &[&version::TLS13],
            Some(Arc::clone(&recording) as _),
        ));
        let presentation = Presentation::leaf(name);
        let mut tls = open_tls(
            address,
            client_config(&fixture, Some(&presentation)),
            IO_TIMEOUT,
        )
        .expect("a connection");
        let result = tls.exchange(&Request::get("/v1/admin/operators"));
        drop(tls);
        let served = handle.join().expect("the server thread");
        assert_eq!(
            *recording.seen.lock().expect("the record"),
            [fixture.chain(&[name])],
            "{name}: the chain the server verified"
        );
        match refusal {
            None => {
                let answer = result.unwrap_or_else(|error| panic!("{name}: {error:?}"));
                assert_eq!(answer.status, StatusCode::NO_CONTENT, "{name}");
                assert!(matches!(served, Served::Answered), "{name}: {served:?}");
            }
            Some((alert, error)) => {
                assert_eq!(alert_of(&result), alert, "{name}");
                assert!(
                    matches!(&served, Served::Failed(failed) if *failed == error),
                    "{name}: {served:?}"
                );
            }
        }
    }
}

/// The recording client's key records the schemes `rustls` offers it, once
/// per handshake, as the server's CertificateRequest listed them less the
/// three RSA PKCS#1 ones TLS 1.3 forbids in a CertificateVerify: a server
/// listing the listener's ten gives [`TLS13_SCHEMES`], in the listener's
/// order, and a server listing two others in another order gives those
/// two in that order, so the record is the server's list, not a constant.
/// The handshakes complete (the record changes nothing). Mutants "no
/// record" (the recorder left out of `Claiming`) and "record a constant"
/// ([`TLS13_SCHEMES`] recorded whatever is offered) fail here.
#[test]
fn the_recording_client_records_the_offered_schemes() {
    let fixture = Fixture::load();
    let reordered = [
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::ED25519,
    ];
    let cases: [(&[SignatureScheme], Vec<SignatureScheme>); 2] = [
        (&LISTENER_SCHEMES, TLS13_SCHEMES.to_vec()),
        (
            &reordered,
            vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ED25519,
            ],
        ),
    ];
    for (listed, offered) in cases {
        let recording = Arc::new(Recording::new(&fixture, listed));
        let (address, handle) = serve_one(in_process_server(
            &fixture,
            &[&version::TLS13],
            Some(Arc::clone(&recording) as _),
        ));
        let (config, recorder) =
            client_config_recording(&fixture, &Presentation::leaf("client_ed25519"));
        assert_eq!(recorder.lists(), Vec::<Vec<SignatureScheme>>::new());
        let mut tls = open_tls(address, config, IO_TIMEOUT).expect("a connection");
        let answer = tls
            .exchange(&Request::get("/"))
            .unwrap_or_else(|error| panic!("{listed:?}: {error:?}"));
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{listed:?}");
        drop(tls);
        let served = handle.join().expect("the server thread");
        assert!(matches!(served, Served::Answered), "{served:?}");
        assert_eq!(recorder.lists(), [offered], "{listed:?}");
    }
}

/// [`client_config_tls12`] speaks TLS 1.2 only: against a server of both
/// versions it negotiates TLS 1.2 (and `http/1.1`) and reads the answer;
/// a TLS 1.3-only server refuses its ClientHello with a `protocol_version`
/// alert, a refusal by the server.
#[test]
fn the_tls_1_2_client_speaks_tls_1_2_only() {
    let fixture = Fixture::load();
    let (address, handle) = serve_one(in_process_server(
        &fixture,
        &[&version::TLS13, &version::TLS12],
        None,
    ));
    let mut tls =
        open_tls(address, client_config_tls12(&fixture, None), IO_TIMEOUT).expect("a connection");
    let answer = tls.exchange(&Request::get("/")).expect("an answer");
    assert_eq!(answer.status, StatusCode::NO_CONTENT);
    assert_eq!(
        tls.stream().conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2)
    );
    assert_eq!(tls.stream().conn.alpn_protocol(), Some(HTTP_1_1));
    drop(tls);
    let served = handle.join().expect("the server thread");
    assert!(matches!(served, Served::Answered), "{served:?}");

    let (address, handle) = serve_one(in_process_server(&fixture, &[&version::TLS13], None));
    let presentation = Presentation::leaf("client_ed25519");
    let mut tls = open_tls(
        address,
        client_config_tls12(&fixture, Some(&presentation)),
        IO_TIMEOUT,
    )
    .expect("a connection");
    let result = tls.exchange(&Request::get("/"));
    assert_eq!(alert_of(&result), rustls::AlertDescription::ProtocolVersion);
    drop(tls);
    let served = handle.join().expect("the server thread");
    assert!(
        matches!(served, Served::Failed(rustls::Error::PeerIncompatible(_))),
        "{served:?}"
    );
}
