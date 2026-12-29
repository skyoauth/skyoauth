//! The TLS configuration's unit tests: the provider's groups, the two
//! canonical public key forms, a connection's configuration, and the key
//! checks of steps 4 and 5 against the shared TLS fixture
//! (`tests/conformance/fixtures/_tls/tls.test-key.json`), its files written
//! to a fresh temporary directory. Each test names, in a comment, the
//! mutants it kills.

use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use rustls::{
    ClientConnection, ConnectionCommon, ServerConfig, ServerConnection, SignatureAlgorithm,
    pki_types::{ServerName, SubjectPublicKeyInfoDer, UnixTime, pem::PemObject as _},
    server::WebPkiClientVerifier,
    sign::Signer,
    time_provider::DefaultTimeProvider,
};
use serde_json::Value;

use super::*;

/// A fresh directory under the system's temporary directory, removed when
/// dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "skyoauth-remote-tls-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    /// Writes `text` to `name`, of mode 0600, and returns its path.
    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The shared TLS fixture, parsed.
fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/conformance/fixtures/_tls/tls.test-key.json");
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

/// The member `member` of the fixture's certificate entry `name`.
fn entry<'a>(fixture: &'a Value, name: &str, member: &str) -> &'a str {
    fixture["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == name)
        .and_then(|entry| entry[member].as_str())
        .unwrap_or_else(|| panic!("no {member} of {name}"))
}

/// The `ClientTls` of the server CA as `--ca`, `cert` as `--cert` and
/// `key` as `--key`, each PEM text.
fn client_tls(ca: &str, cert: &str, key: &str) -> Result<ClientTls, CredentialError> {
    let dir = TempDir::new();
    let ca = CertificateChain::load(&dir.file("ca.pem", ca), CredentialFlag::Ca)?;
    let cert = CertificateChain::load(&dir.file("cert.pem", cert), CredentialFlag::Cert)?;
    let key = ClientKey::load(&dir.file("key.pem", key))?;
    ClientTls::new(&ca, &cert, key, Arc::new(DefaultTimeProvider))
}

/// The `ClientTls` of the fixture's `client`, trusting the server CA.
fn fixture_tls(fixture: &Value, client: &str) -> Result<ClientTls, CredentialError> {
    client_tls(
        entry(fixture, "server_ca", "certificate"),
        entry(fixture, client, "certificate"),
        entry(fixture, client, "private_key"),
    )
}

// Mutants: a group added, dropped or reordered; the provider's own order
// used.
#[test]
fn the_client_offers_the_hybrid_group_then_x25519() {
    let names: Vec<String> = provider()
        .kx_groups
        .iter()
        .map(|group| format!("{:?}", group.name()))
        .collect();
    assert_eq!(names, KX_GROUPS);
}

// Mutants: the length, the prefix or the point's first byte not compared;
// a kind's form taken for the other kind.
#[test]
fn a_public_key_is_one_of_the_two_canonical_forms() {
    let ed25519 = [&ED25519_SPKI_PREFIX[..], &[9; 32]].concat();
    let p256 = [&P256_SPKI_PREFIX[..], &[UNCOMPRESSED_POINT], &[9; 64]].concat();
    assert!(check_public_key(KeyKind::Ed25519, &ed25519));
    assert!(check_public_key(KeyKind::EcdsaP256, &p256));
    assert!(!check_public_key(KeyKind::EcdsaP256, &ed25519));
    assert!(!check_public_key(KeyKind::Ed25519, &p256));
    // One byte short or long, a prefix byte changed.
    for (kind, good) in [(KeyKind::Ed25519, &ed25519), (KeyKind::EcdsaP256, &p256)] {
        assert!(!check_public_key(kind, &good[..good.len() - 1]));
        assert!(!check_public_key(kind, &[&good[..], &[9]].concat()));
        let mut changed = good.clone();
        changed[3] ^= 1;
        assert!(!check_public_key(kind, &changed));
    }
    let mut compressed = p256.clone();
    compressed[P256_SPKI_PREFIX.len()] = 0x02;
    assert!(!check_public_key(KeyKind::EcdsaP256, &compressed));
    // A P-384 key's form: its algorithm and curve, then a 97-byte point.
    let p384 = [
        &[0x30, 0x76, 0x30, 0x10, 0x06, 0x07][..],
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
        &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00],
        &[UNCOMPRESSED_POINT],
        &[9; 96],
    ]
    .concat();
    assert!(!check_public_key(KeyKind::EcdsaP256, &p384));
}

// Mutants: the provider's public key not compared with the canonical forms
// (each fixture key's own public key is one of them); the key loaded with
// the other kind's function.
#[test]
fn each_good_fixture_key_loads_and_matches_its_certificate() {
    let fixture = fixture();
    for client in ["client_ed25519", "client_p256", "client_rsa_ca_p256"] {
        let tls = fixture_tls(&fixture, client).unwrap_or_else(|err| panic!("{client}: {err}"));
        assert_eq!(format!("{tls:?}"), "ClientTls(..)");
    }
}

// Mutants: `keys_match` not called (a key taken with another key's
// certificate); its mismatch mapped to the certificate's refusal; the
// certificate's parse failure taken.
#[test]
fn a_key_that_is_not_the_certificates_is_refused() {
    let fixture = fixture();
    let refused = |flag, problem| Err(CredentialError::Refused { flag, problem });
    assert_eq!(
        fixture_tls(&fixture, "client_ed25519_mismatched_key").map(drop),
        refused(CredentialFlag::Key, ContentProblem::KeyMismatch)
    );
    // An Ed25519 key with a P-256 certificate, and the other way round.
    for (cert, key) in [
        ("client_p256", "client_ed25519"),
        ("client_ed25519", "client_p256"),
        ("client_ed25519", "client_unrelated_ca"),
    ] {
        assert_eq!(
            client_tls(
                entry(&fixture, "server_ca", "certificate"),
                entry(&fixture, cert, "certificate"),
                entry(&fixture, key, "private_key"),
            )
            .map(drop),
            refused(CredentialFlag::Key, ContentProblem::KeyMismatch),
            "{cert} {key}"
        );
    }
    // A first certificate that is one DER SEQUENCE but no certificate.
    let garbage = "-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n";
    assert_eq!(
        client_tls(
            entry(&fixture, "server_ca", "certificate"),
            garbage,
            entry(&fixture, "client_ed25519", "private_key"),
        )
        .map(drop),
        refused(CredentialFlag::Cert, ContentProblem::CertificateUnreadable)
    );
    // The same as `--ca`: no trust anchor.
    assert_eq!(
        client_tls(
            garbage,
            entry(&fixture, "client_ed25519", "certificate"),
            entry(&fixture, "client_ed25519", "private_key"),
        )
        .map(drop),
        refused(CredentialFlag::Ca, ContentProblem::NotTrustAnchor)
    );
}

// Mutants: a garbage intermediate refused or dropped by the client (it is
// sent verbatim: the server's chain check decides on it); the chain
// reordered.
#[test]
fn the_chain_is_kept_verbatim_after_the_first_certificate() {
    let fixture = fixture();
    let garbage = "-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n";
    let cert = format!(
        "{}{garbage}{}",
        entry(&fixture, "client_ed25519", "certificate"),
        entry(&fixture, "client_ca", "certificate")
    );
    let tls = client_tls(
        entry(&fixture, "server_ca", "certificate"),
        &cert,
        entry(&fixture, "client_ed25519", "private_key"),
    )
    .unwrap();
    let (config, _) = tls.connection_config(None);
    let certified = config
        .client_auth_cert_resolver
        .resolve(&[], &[SignatureScheme::ED25519])
        .unwrap();
    assert_eq!(certified.cert.len(), 3);
    assert_eq!(certified.cert[1].as_ref(), [0x30, 0x03, 0x02, 0x01, 0x00]);
}

/// The fixture's clock, at which its certificates are valid.
#[derive(Debug)]
struct FixtureTime(u64);

impl TimeProvider for FixtureTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
    }
}

/// A key held outside the client, as an adapter's: the client gets no more
/// of it than [`SigningKey`] gives, and `signed` counts what it signed.
#[derive(Debug)]
struct OutsideKey {
    held: Arc<dyn SigningKey>,
    signed: Arc<AtomicU32>,
    public: bool,
}

#[derive(Debug)]
struct CountingSigner {
    held: Box<dyn Signer>,
    signed: Arc<AtomicU32>,
}

impl SigningKey for OutsideKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let held = self.held.choose_scheme(offered)?;
        let signed = Arc::clone(&self.signed);
        Some(Box::new(CountingSigner { held, signed }))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.public.then(|| self.held.public_key()).flatten()
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.held.algorithm()
    }
}

impl Signer for CountingSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.signed.fetch_add(1, Ordering::SeqCst);
        self.held.sign(message)
    }

    fn scheme(&self) -> SignatureScheme {
        self.held.scheme()
    }
}

/// The fixture's `client_p256` or `client_ed25519` key as [`OutsideKey`].
fn outside_key(fixture: &Value, client: &str, public: bool) -> (Arc<OutsideKey>, Arc<AtomicU32>) {
    let der = PrivateKeyDer::from_pem_slice(entry(fixture, client, "private_key").as_bytes());
    let held = aws_lc_rs::sign::any_supported_type(&der.unwrap()).unwrap();
    let signed = Arc::new(AtomicU32::new(0));
    let key = OutsideKey {
        held,
        signed: Arc::clone(&signed),
        public,
    };
    (Arc::new(key), signed)
}

/// [`ClientTls::with_signer`] of `signer` with the certificate of the
/// fixture's `client`.
fn signer_tls(
    fixture: &Value,
    client: &str,
    signer: Arc<OutsideKey>,
) -> Result<ClientTls, CredentialError> {
    let dir = TempDir::new();
    let ca = entry(fixture, "server_ca", "certificate");
    let ca = CertificateChain::load(&dir.file("ca.pem", ca), CredentialFlag::Ca)?;
    let cert = entry(fixture, client, "certificate");
    let cert = CertificateChain::load(&dir.file("cert.pem", cert), CredentialFlag::Cert)?;
    let clock = fixture["clock_unix"].as_u64().unwrap();
    ClientTls::with_signer(&ca, &cert, signer, Arc::new(FixtureTime(clock)))
}

fn certificate(fixture: &Value, name: &str) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(entry(fixture, name, "certificate").as_bytes()).unwrap()
}

/// Moves every TLS byte `from` has waiting into `to`.
fn pass<A, B>(from: &mut ConnectionCommon<A>, to: &mut ConnectionCommon<B>) -> bool {
    let mut bytes = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut bytes).unwrap();
    }
    let mut rest = &bytes[..];
    while !rest.is_empty() {
        to.read_tls(&mut rest).unwrap();
        to.process_new_packets().unwrap();
    }
    !bytes.is_empty()
}

// Mutants: the signer not used by the handshake (another key loaded, or no
// certificate sent).
#[test]
fn a_handshake_signs_with_the_callers_signer() {
    let fixture = fixture();
    let clock = fixture["clock_unix"].as_u64().unwrap();
    for client in ["client_ed25519", "client_p256"] {
        let (key, signed) = outside_key(&fixture, client, true);
        let tls = signer_tls(&fixture, client, key).unwrap();
        let (config, requested) = tls.connection_config(None);

        let mut roots = RootCertStore::empty();
        roots.add(certificate(&fixture, "client_ca")).unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap();
        let server_key = entry(&fixture, "server_localhost", "private_key");
        let server = ServerConfig::builder_with_details(provider(), Arc::new(FixtureTime(clock)))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![certificate(&fixture, "server_localhost")],
                PrivateKeyDer::from_pem_slice(server_key.as_bytes()).unwrap(),
            )
            .unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut client_side = ClientConnection::new(config, name).unwrap();
        let mut server_side = ServerConnection::new(Arc::new(server)).unwrap();
        while pass(&mut client_side, &mut server_side) | pass(&mut server_side, &mut client_side) {}

        assert!(!server_side.is_handshaking(), "{client}");
        assert!(requested.asked() && requested.usable(), "{client}");
        assert_eq!(signed.load(Ordering::SeqCst), 1, "{client}");
        assert_eq!(
            server_side.peer_certificates(),
            Some(&[certificate(&fixture, client)][..]),
            "{client}"
        );
    }
}

// Mutants: a signer with no public key taken, or one in neither canonical
// form (its own certificate's, so only the form refuses it); a signer not
// compared with the certificate.
#[test]
fn a_signer_that_is_not_the_certificates_is_refused() {
    let fixture = fixture();
    let refused = |problem| {
        Err(CredentialError::Refused {
            flag: CredentialFlag::Key,
            problem,
        })
    };
    let (mute, _) = outside_key(&fixture, "client_ed25519", false);
    assert_eq!(
        signer_tls(&fixture, "client_ed25519", mute).map(drop),
        refused(ContentProblem::PublicKeyForm)
    );
    for client in ["client_p384", "client_rsa2048"] {
        let (signer, _) = outside_key(&fixture, client, true);
        assert_eq!(
            signer_tls(&fixture, client, signer).map(drop),
            refused(ContentProblem::PublicKeyForm),
            "{client}"
        );
    }
    let (other, signed) = outside_key(&fixture, "client_p256", true);
    assert_eq!(
        signer_tls(&fixture, "client_ed25519", other).map(drop),
        refused(ContentProblem::KeyMismatch)
    );
    assert_eq!(signed.load(Ordering::SeqCst), 0);
}

// Mutants: resumption or early data left on; another ALPN list; the
// resolver not recording the request, or giving no certificate; a record
// shared between connections.
#[test]
fn a_connection_config_has_no_resumption_and_records_the_request() {
    let fixture = fixture();
    let tls = fixture_tls(&fixture, "client_ed25519").unwrap();
    let (config, requested) = tls.connection_config(None);
    assert!(!config.enable_early_data);
    assert_eq!(config.alpn_protocols, [b"http/1.1".to_vec()]);
    assert_eq!(
        format!("{:?}", config.resumption),
        format!("{:?}", Resumption::disabled())
    );
    assert!(!requested.asked());
    assert!(config.client_auth_cert_resolver.has_certs());
    assert!(
        config
            .client_auth_cert_resolver
            .resolve(&[], &[SignatureScheme::ED25519])
            .is_some()
    );
    assert!(requested.asked());
    assert!(requested.usable());
    assert!(!tls.connection_config(None).1.asked());
    assert!(!tls.connection_config(None).1.usable());
    assert_eq!(format!("{requested:?}"), "CertificateRequest(..)");
}

// Mutants: the resolver giving the certificate, or recording it usable,
// whatever schemes the server offers (`choose_scheme` not asked): rustls
// would then send an empty certificate and the client its request.
#[test]
fn a_request_offering_no_scheme_the_key_signs_with_is_not_usable() {
    let fixture = fixture();
    let rsa_only = [
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PSS_SHA512,
    ];
    for (client, own, other) in [
        (
            "client_ed25519",
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ),
        (
            "client_p256",
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ED25519,
        ),
    ] {
        let tls = fixture_tls(&fixture, client).unwrap();
        for offered in [&rsa_only[..], &[other], &[]] {
            let (config, requested) = tls.connection_config(None);
            let resolver = &config.client_auth_cert_resolver;
            assert!(
                resolver.resolve(&[], offered).is_none(),
                "{client} {offered:?}"
            );
            assert!(requested.asked(), "{client} {offered:?}");
            assert!(!requested.usable(), "{client} {offered:?}");
        }
        let (config, requested) = tls.connection_config(None);
        let offered = [rsa_only[0], other, own];
        assert!(
            config
                .client_auth_cert_resolver
                .resolve(&[], &offered)
                .is_some()
        );
        assert!(requested.asked() && requested.usable(), "{client}");
    }
}
