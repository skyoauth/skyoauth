//! The fixture path of this package and the entries of the test key files
//! that the provider mocks use: `_tls/tls.test-key.json` and
//! `_oidc/oidc.test-key.json` (docs/testing/conformance-layout.md §1.3).
//!
//! `fixtures_dir` is how this library resolves the fixture path: it
//! asserts that the directory exists (§1.3, "Each reader has its own fixture
//! path"). It is not the package's only resolver: modules of the test
//! targets build the same path themselves (for example `harness::admin_tls`
//! of the `pg` target, which also has a fuller reader of
//! `_tls/tls.test-key.json`). This library cannot use a module of a test
//! target, so it keeps this small reader, which reads a certificate entry or
//! an OIDC key by name and nothing else.

use std::path::PathBuf;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde_json::Value;

/// `CARGO_MANIFEST_DIR/conformance/fixtures`, asserted to be a directory.
pub fn fixtures_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance/fixtures");
    assert!(
        dir.is_dir(),
        "the fixture directory {} is missing",
        dir.display()
    );
    dir
}

/// The certificate entry `name` of `_tls/tls.test-key.json`; exactly one
/// entry must have that name.
pub fn tls_entry(name: &str) -> Value {
    let path = fixtures_dir().join("_tls/tls.test-key.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let file: Value = serde_json::from_str(&text).expect("the TLS test key file is JSON");
    let matches: Vec<&Value> = file["certificates"]
        .as_array()
        .expect("the TLS test key file has a certificate list")
        .iter()
        .filter(|entry| entry["name"] == name)
        .collect();
    assert_eq!(matches.len(), 1, "exactly one TLS fixture entry {name}");
    matches[0].clone()
}

/// The certificate of entry `name`, DER.
pub fn tls_certificate(name: &str) -> CertificateDer<'static> {
    let entry = tls_entry(name);
    let pem = entry["certificate"].as_str().expect("a certificate PEM");
    CertificateDer::from_pem_slice(pem.as_bytes())
        .unwrap_or_else(|error| panic!("the certificate of {name}: {error}"))
}

/// The private key of leaf entry `name`, DER (PKCS#8).
pub fn tls_private_key(name: &str) -> PrivateKeyDer<'static> {
    let entry = tls_entry(name);
    let pem = entry["private_key"].as_str().expect("a private key PEM");
    PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .unwrap_or_else(|error| panic!("the private key of {name}: {error}"))
}

/// The private key `name` of `_oidc/oidc.test-key.json`, DER (PKCS#8), and
/// its modulus length in bits as the file states it; exactly one entry must
/// have that name.
pub fn oidc_private_key(name: &str) -> (PrivateKeyDer<'static>, u64) {
    let path = fixtures_dir().join("_oidc/oidc.test-key.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let file: Value = serde_json::from_str(&text).expect("the token signing key file is JSON");
    let matches: Vec<&Value> = file["keys"]
        .as_array()
        .expect("the token signing key file has a key list")
        .iter()
        .filter(|entry| entry["name"] == name)
        .collect();
    assert_eq!(matches.len(), 1, "exactly one token signing key {name}");
    let pem = matches[0]["private_key"]
        .as_str()
        .expect("a private key PEM");
    let key = PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .unwrap_or_else(|error| panic!("the private key {name}: {error}"));
    (key, matches[0]["bits"].as_u64().expect("a key size"))
}
