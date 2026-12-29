//! The credential files against the shared TLS fixture
//! (`tests/conformance/fixtures/_tls/tls.test-key.json`, whose keys and
//! certificates the service's admin listener and audit sink tests also
//! read), on files in a fresh temporary directory: every fixture key taken
//! or refused as its algorithm and form say, the file rules (mode, owner,
//! link, kind, size), the certificate files, the redaction of every value
//! and the wipe of the key. Each test names, in a comment, the mutants it
//! kills.

use std::{
    fs,
    os::unix::fs::{PermissionsExt as _, symlink},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

use serde_json::Value;

use super::*;

/// A fresh directory under the system's temporary directory, its name
/// holding a sentinel so that a path shown anywhere is found; removed when
/// dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "skyoauth-remote-SENTINEL-dir-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    /// Writes `bytes` to `name` in the directory with `mode`, and returns
    /// its path (git keeps no mode, so each case sets its own).
    fn file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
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
        .join("..")
        .join("tests")
        .join("conformance")
        .join("fixtures")
        .join("_tls")
        .join("tls.test-key.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    serde_json::from_str(&text).unwrap()
}

/// The string member `name` of `value`.
fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name]
        .as_str()
        .unwrap_or_else(|| panic!("{name} is not a string in {value}"))
}

/// The array member `name` of `value`.
fn list<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    value[name]
        .as_array()
        .unwrap_or_else(|| panic!("{name} is not an array in {value}"))
}

/// The fixture's certificate entry `name`.
fn certificate<'a>(fixture: &'a Value, name: &str) -> &'a Value {
    list(fixture, "certificates")
        .iter()
        .find(|entry| text(entry, "name") == name)
        .unwrap_or_else(|| panic!("no certificate {name}"))
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 of `bytes`, padded: independent of the module's own
/// decoder, so a fault there cannot hide here.
fn base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0_u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let value = (u32::from(group[0]) << 16) | (u32::from(group[1]) << 8) | u32::from(group[2]);
        for at in 0..4 {
            if at <= chunk.len() {
                out.push(char::from(
                    ALPHABET[((value >> (18 - 6 * at)) & 0x3f) as usize],
                ));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The bytes of the base64 body of a PEM text's first section: the lines
/// between its first two dashed lines, decoded by position in the
/// alphabet.
fn pem_der(pem: &str) -> Vec<u8> {
    let body: String = pem
        .lines()
        .skip_while(|line| !line.starts_with("-----BEGIN "))
        .skip(1)
        .take_while(|line| !line.starts_with("-----"))
        .collect();
    let values: Vec<u32> = body
        .bytes()
        .filter(|byte| *byte != b'=')
        .map(|byte| {
            u32::try_from(ALPHABET.iter().position(|symbol| *symbol == byte).unwrap()).unwrap()
        })
        .collect();
    let mut bytes = Vec::new();
    for group in values.chunks(4) {
        let value = group.iter().enumerate().fold(0_u32, |value, (at, sextet)| {
            value | (sextet << (18 - 6 * at))
        });
        for at in 0..group.len() - 1 {
            bytes.push(((value >> (16 - 8 * at)) & 0xff) as u8);
        }
    }
    bytes
}

/// The key's DER as the key holds it.
fn held(key: &ClientKey) -> &[u8] {
    &key.der[..key.length]
}

/// Writes `pem` to a key file of mode 0600 and loads it.
fn load_key(dir: &TempDir, pem: &[u8]) -> Result<ClientKey, CredentialError> {
    ClientKey::load(&dir.file("client.key", pem, 0o600))
}

fn refused(problem: ContentProblem) -> CredentialError {
    CredentialError::Refused {
        flag: CredentialFlag::Key,
        problem,
    }
}

fn io_error(problem: FileProblem) -> CredentialError {
    CredentialError::Io {
        flag: CredentialFlag::Key,
        problem,
    }
}

// Mutants: the Ed25519 or the P-256 arm of the kind check refusing; the
// P-256 curve comparison dropped (P-384 and P-521 taken); the catch-all
// taking RSA or ML-DSA; the key's DER not the PEM's (a decoder fault).
#[test]
fn every_fixture_key_is_taken_or_refused_by_its_kind() {
    let fixture = fixture();
    let dir = TempDir::new();
    let mut seen = Vec::new();
    for entry in list(&fixture, "certificates") {
        let Some(pem) = entry["private_key"].as_str() else {
            continue;
        };
        let name = text(entry, "name");
        let algorithm = text(entry, "key_algorithm");
        let loaded = load_key(&dir, pem.as_bytes());
        match algorithm {
            "Ed25519" | "P-256" => {
                let key = loaded.unwrap_or_else(|err| panic!("{name}: {err}"));
                let kind = if algorithm == "Ed25519" {
                    KeyKind::Ed25519
                } else {
                    KeyKind::EcdsaP256
                };
                assert_eq!(key.kind(), kind, "{name}");
                assert_eq!(held(&key), pem_der(pem), "{name}");
            }
            // Its PEM is over the 4 KiB cap: refused as too large, exit 3.
            "RSA-8192" => assert_eq!(
                loaded.unwrap_err(),
                io_error(FileProblem::TooLarge),
                "{name}"
            ),
            "P-384" | "P-521" | "RSA-2048" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => {
                assert_eq!(
                    loaded.unwrap_err(),
                    refused(ContentProblem::KeyKind),
                    "{name}"
                );
            }
            other => panic!("{name}: a key algorithm this test does not know: {other}"),
        }
        seen.push(algorithm.to_owned());
    }
    for algorithm in [
        "Ed25519",
        "P-256",
        "P-384",
        "P-521",
        "RSA-2048",
        "RSA-8192",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
    ] {
        assert!(
            seen.iter().any(|seen| seen == algorithm),
            "no {algorithm} key"
        );
    }
}

// Mutants: `begin_lines` not counted first (two sections taken, or refused
// as framing); each label arm of `decode_key` dropped; text outside the
// section taken.
#[test]
fn every_fixture_key_file_is_refused_as_its_form() {
    let fixture = fixture();
    let dir = TempDir::new();
    let files = list(&fixture, "key_files");
    for (name, problem) in [
        ("client_p256_sec1", ContentProblem::EcPrivateKey),
        ("client_rsa2048_pkcs1", ContentProblem::RsaPrivateKey),
        (
            "client_ed25519_encrypted",
            ContentProblem::EncryptedPrivateKey,
        ),
        ("client_ed25519_two_sections", ContentProblem::SecondSection),
        ("client_ed25519_text_before", ContentProblem::Framing),
        ("client_ed25519_text_after", ContentProblem::Framing),
    ] {
        let entry = files
            .iter()
            .find(|entry| text(entry, "name") == name)
            .unwrap_or_else(|| panic!("no key file {name}"));
        assert!(text(entry, "expected").starts_with("refused: "), "{name}");
        assert_eq!(
            load_key(&dir, text(entry, "private_key").as_bytes()).unwrap_err(),
            refused(problem),
            "{name}"
        );
    }
    assert_eq!(files.len(), 6, "a key file this test does not check");
}

/// The PEM of `der` as a `label` section, in lines of 64 symbols.
fn section(label: &str, der: &[u8]) -> String {
    let encoded = base64(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

// Mutants: the label arm of another section; the NoSection arm; the PEM
// framing's CRLF handling; the DER structure refused as a kind.
#[test]
fn a_key_file_is_one_pkcs8_section_and_nothing_else() {
    let fixture = fixture();
    let dir = TempDir::new();
    let good = text(certificate(&fixture, "client_ed25519"), "private_key");
    let der = pem_der(good);
    assert!(load_key(&dir, good.as_bytes()).is_ok());
    // CRLF line endings, and no final line ending.
    assert!(load_key(&dir, good.replace('\n', "\r\n").as_bytes()).is_ok());
    assert!(load_key(&dir, good.trim_end().as_bytes()).is_ok());
    let certificate_pem = text(certificate(&fixture, "client_ed25519"), "certificate");
    for (case, pem, problem) in [
        ("empty", String::new(), ContentProblem::NoSection),
        ("a newline", "\n".to_owned(), ContentProblem::Framing),
        (
            "a CERTIFICATE section",
            certificate_pem.to_owned(),
            ContentProblem::OtherSection,
        ),
        (
            "a PUBLIC KEY section",
            section("PUBLIC KEY", &der),
            ContentProblem::OtherSection,
        ),
        (
            "a key and a certificate",
            format!("{good}{certificate_pem}"),
            ContentProblem::SecondSection,
        ),
        (
            "a BEGIN line inside the body",
            good.replacen('\n', "\n-----BEGIN PRIVATE KEY-----\n", 1),
            ContentProblem::SecondSection,
        ),
        (
            "an empty line after the section",
            format!("{good}\n"),
            ContentProblem::Framing,
        ),
        (
            "a space after the END line",
            good.replace("KEY-----\n", "KEY----- \n"),
            ContentProblem::Framing,
        ),
        (
            "not base64",
            good.replacen("MC4", "MC*", 1),
            ContentProblem::Base64,
        ),
        (
            "not DER",
            section("PRIVATE KEY", b"not a key at all"),
            ContentProblem::NotPkcs8,
        ),
        (
            "the DER and a byte more",
            section("PRIVATE KEY", &[&der[..], &[0]].concat()),
            ContentProblem::NotPkcs8,
        ),
    ] {
        assert_eq!(
            load_key(&dir, pem.as_bytes()).unwrap_err(),
            refused(problem),
            "{case}"
        );
    }
}

// Mutants: the mode mask or the 0600 comparison changed (another mode, or
// a special bit, taken); the mode checked on the opened file only or the
// path only (both are, and the two cannot differ without a race).
#[test]
fn the_key_file_must_be_of_mode_0600() {
    let fixture = fixture();
    let dir = TempDir::new();
    let pem = text(certificate(&fixture, "client_p256"), "private_key");
    let path = dir.file("client.key", pem.as_bytes(), 0o600);
    assert!(ClientKey::load(&path).is_ok());
    for mode in [
        0o644, 0o640, 0o604, 0o400, 0o700, 0o601, 0o610, 0o660, 0o666, 0o200, 0o000, 0o4600,
        0o2600, 0o1600,
    ] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            ClientKey::load(&path).unwrap_err(),
            io_error(FileProblem::Mode),
            "{mode:o}"
        );
    }
}

// Mutant: the owner comparison dropped or inverted. `check` takes the owner
// to compare with, so another owner is a different number: no other user (and
// no root) is needed.
#[test]
fn the_key_file_must_be_owned_by_the_effective_user() {
    use std::os::unix::fs::MetadataExt as _;
    let fixture = fixture();
    let dir = TempDir::new();
    let pem = text(certificate(&fixture, "client_ed25519"), "private_key");
    let path = dir.file("client.key", pem.as_bytes(), 0o600);
    let metadata = fs::metadata(&path).unwrap();
    let owner = effective_owner().unwrap();
    assert_eq!(
        owner,
        metadata.uid(),
        "the effective user owns a file it creates"
    );
    assert_eq!(check(&metadata, Some(owner), 4096), Ok(()));
    assert_eq!(
        check(&metadata, Some(owner.wrapping_add(1)), 4096),
        Err(FileProblem::NotOwned)
    );
}

// Mutants: the link check dropped (a link to a good key followed); the
// regular-file check dropped; the size checks off by one.
#[test]
fn the_key_file_is_a_regular_file_of_at_most_4_kib() {
    let fixture = fixture();
    let dir = TempDir::new();
    let pem = text(certificate(&fixture, "client_ed25519"), "private_key");
    let target = dir.file("client.key", pem.as_bytes(), 0o600);
    let link = dir.0.join("link.key");
    symlink(&target, &link).unwrap();
    assert_eq!(
        ClientKey::load(&link).unwrap_err(),
        io_error(FileProblem::SymbolicLink)
    );
    let directory = dir.0.join("directory.key");
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        ClientKey::load(&directory).unwrap_err(),
        io_error(FileProblem::NotRegularFile)
    );
    assert!(matches!(
        ClientKey::load(&dir.0.join("missing.key")).unwrap_err(),
        CredentialError::Io {
            flag: CredentialFlag::Key,
            problem: FileProblem::Unreadable(io::ErrorKind::NotFound)
        }
    ));
    // 4096 bytes are read (and refused for their text); 4097 are not.
    let at_cap = dir.file("cap.key", &[b'x'; MAX_KEY_FILE_BYTES], 0o600);
    assert_eq!(
        ClientKey::load(&at_cap).unwrap_err(),
        refused(ContentProblem::Framing)
    );
    let over = dir.file("over.key", &[b'x'; MAX_KEY_FILE_BYTES + 1], 0o600);
    assert_eq!(
        ClientKey::load(&over).unwrap_err(),
        io_error(FileProblem::TooLarge)
    );
    // A good key padded past the cap with whitespace is still too large.
    let mut padded = pem.as_bytes().to_vec();
    padded.resize(MAX_KEY_FILE_BYTES + 1, b'\n');
    let padded = dir.file("padded.key", &padded, 0o600);
    assert_eq!(
        ClientKey::load(&padded).unwrap_err(),
        io_error(FileProblem::TooLarge)
    );
}

fn cert_error(flag: CredentialFlag, problem: ContentProblem) -> CredentialError {
    CredentialError::Refused { flag, problem }
}

// Mutants: the certificate count bound off by one; the label check of a
// certificate section dropped; the DER shape check dropped; the owner or
// mode check applied to a certificate file; `--key` taken as a
// certificate file.
#[test]
fn a_certificate_file_is_one_to_eight_certificates() {
    let fixture = fixture();
    let dir = TempDir::new();
    let leaf = text(certificate(&fixture, "client_ed25519"), "certificate");
    let ca = text(certificate(&fixture, "client_ca"), "certificate");
    // Mode 0644, the usual mode of a certificate: taken.
    let path = dir.file("client.crt", format!("{leaf}{ca}").as_bytes(), 0o644);
    let chain = CertificateChain::load(&path, CredentialFlag::Cert).unwrap();
    assert_eq!(chain.count(), 2);
    let ders: Vec<&[u8]> = chain.certificates().collect();
    assert_eq!(ders, [pem_der(leaf), pem_der(ca)]);
    let ca_path = dir.file("ca.crt", ca.as_bytes(), 0o644);
    assert_eq!(
        CertificateChain::load(&ca_path, CredentialFlag::Ca)
            .unwrap()
            .count(),
        1
    );
    let eight = dir.file("eight.crt", leaf.repeat(8).as_bytes(), 0o644);
    assert_eq!(
        CertificateChain::load(&eight, CredentialFlag::Cert)
            .unwrap()
            .count(),
        8
    );
    let key = text(certificate(&fixture, "client_ed25519"), "private_key");
    for (flag, case, pem, problem) in [
        (
            CredentialFlag::Cert,
            "nine",
            leaf.repeat(9),
            ContentProblem::TooManyCertificates,
        ),
        (
            CredentialFlag::Ca,
            "empty",
            String::new(),
            ContentProblem::NoSection,
        ),
        (
            CredentialFlag::Cert,
            "a key",
            format!("{leaf}{key}"),
            ContentProblem::OtherSection,
        ),
        (
            CredentialFlag::Ca,
            "text before",
            format!("subject=CN=x\n{ca}"),
            ContentProblem::Framing,
        ),
        (
            CredentialFlag::Cert,
            "not base64",
            leaf.replacen("MII", "M*I", 1),
            ContentProblem::Base64,
        ),
        (
            CredentialFlag::Cert,
            "not one SEQUENCE",
            section("CERTIFICATE", &[&pem_der(leaf)[..], &[0]].concat()),
            ContentProblem::NotCertificate,
        ),
        (
            CredentialFlag::Ca,
            "an OCTET STRING",
            section("CERTIFICATE", &[0x04, 0x01, 0x00]),
            ContentProblem::NotCertificate,
        ),
    ] {
        let path = dir.file("case.crt", pem.as_bytes(), 0o644);
        assert_eq!(
            CertificateChain::load(&path, flag).unwrap_err(),
            cert_error(flag, problem),
            "{case}"
        );
    }
    assert_eq!(
        CertificateChain::load(&path, CredentialFlag::Key).unwrap_err(),
        cert_error(CredentialFlag::Key, ContentProblem::OtherSection)
    );
}

// Mutants: the certificate cap off by one; the link check dropped for a
// certificate file.
#[test]
fn a_certificate_file_is_a_regular_file_of_at_most_64_kib() {
    let fixture = fixture();
    let dir = TempDir::new();
    let leaf = text(certificate(&fixture, "client_ed25519"), "certificate");
    let target = dir.file("client.crt", leaf.as_bytes(), 0o644);
    let link = dir.0.join("link.crt");
    symlink(&target, &link).unwrap();
    for flag in [CredentialFlag::Ca, CredentialFlag::Cert] {
        assert_eq!(
            CertificateChain::load(&link, flag).unwrap_err(),
            CredentialError::Io {
                flag,
                problem: FileProblem::SymbolicLink
            }
        );
        let at_cap = dir.file("cap.crt", &[b'x'; MAX_CERTIFICATE_FILE_BYTES], 0o644);
        assert_eq!(
            CertificateChain::load(&at_cap, flag).unwrap_err(),
            cert_error(flag, ContentProblem::Framing)
        );
        let over = dir.file("over.crt", &[b'x'; MAX_CERTIFICATE_FILE_BYTES + 1], 0o644);
        assert_eq!(
            CertificateChain::load(&over, flag).unwrap_err(),
            CredentialError::Io {
                flag,
                problem: FileProblem::TooLarge
            }
        );
    }
}

// Mutants: the `--body` cap off by one; its link check dropped; its bytes
// changed or cut; a `--body` file taken as a certificate file; its error
// naming another flag.
#[test]
fn a_body_file_is_a_regular_file_of_at_most_64_kib() {
    let dir = TempDir::new();
    let body = |error| CredentialError::Io {
        flag: CredentialFlag::Body,
        problem: error,
    };
    let at_cap = vec![b'{'; MAX_BODY_BYTES];
    let path = dir.file("cap.json", &at_cap, 0o644);
    assert_eq!(read_body(&path).unwrap(), at_cap);
    let link = dir.0.join("link.json");
    symlink(&path, &link).unwrap();
    assert_eq!(
        read_body(&link).unwrap_err(),
        body(FileProblem::SymbolicLink)
    );
    let over = dir.file("over.json", &[b'{'; MAX_BODY_BYTES + 1], 0o644);
    assert_eq!(read_body(&over).unwrap_err(), body(FileProblem::TooLarge));
    assert_eq!(
        read_body(&dir.0).unwrap_err(),
        body(FileProblem::NotRegularFile)
    );
    assert_eq!(
        read_body(&over).unwrap_err().to_string(),
        "--body: the file is larger than 65536 bytes"
    );
    let empty = dir.file("empty.json", b"", 0o600);
    assert!(read_body(&empty).unwrap().is_empty());
    assert_eq!(
        CertificateChain::load(&path, CredentialFlag::Body).unwrap_err(),
        cert_error(CredentialFlag::Body, ContentProblem::OtherSection)
    );
}

// Mutants: the keyset create's `--body` cap off by one, or the trust
// source's cap taken for it; its message naming another cap or flag.
#[test]
fn a_keyset_body_file_is_a_regular_file_of_at_most_128_kib() {
    let dir = TempDir::new();
    let body = |error| CredentialError::Io {
        flag: CredentialFlag::KeysetBody,
        problem: error,
    };
    let at_cap = vec![b'{'; MAX_KEYSET_BODY_BYTES];
    let path = dir.file("cap.json", &at_cap, 0o644);
    assert_eq!(read_keyset_body(&path).unwrap(), at_cap);
    assert_eq!(
        read_body(&path).unwrap_err().to_string(),
        "--body: the file is larger than 65536 bytes"
    );
    let over = dir.file("over.json", &[b'{'; MAX_KEYSET_BODY_BYTES + 1], 0o644);
    assert_eq!(
        read_keyset_body(&over).unwrap_err(),
        body(FileProblem::TooLarge)
    );
    assert_eq!(
        read_keyset_body(&over).unwrap_err().to_string(),
        "--body: the file is larger than 131072 bytes"
    );
    let link = dir.0.join("link.json");
    symlink(&path, &link).unwrap();
    assert_eq!(
        read_keyset_body(&link).unwrap_err(),
        body(FileProblem::SymbolicLink)
    );
    assert_eq!(
        CertificateChain::load(&path, CredentialFlag::KeysetBody).unwrap_err(),
        cert_error(CredentialFlag::KeysetBody, ContentProblem::OtherSection)
    );
}

/// The ways `bytes` could be shown: hexadecimal (lower and upper case,
/// whole and the first 8 bytes), the start of the `Debug` of the bytes
/// (decimal and hexadecimal), base64 (standard and URL-safe, padded and
/// unpadded), and the bytes as text when they are.
fn needles_of(bytes: &[u8]) -> Vec<String> {
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let standard = base64(bytes);
    let url = standard.replace('+', "-").replace('/', "_");
    let mut needles = vec![
        hex.clone(),
        hex.to_ascii_uppercase(),
        hex[..16].to_owned(),
        hex[..16].to_ascii_uppercase(),
        format!("{:?}", &bytes[..4])
            .trim_end_matches(']')
            .to_owned(),
        format!("{:x?}", &bytes[..4])
            .trim_end_matches(']')
            .to_owned(),
        standard.trim_end_matches('=').to_owned(),
        url.trim_end_matches('=').to_owned(),
        standard[..16].to_owned(),
        url[..16].to_owned(),
        standard,
        url,
    ];
    if let Ok(text) = std::str::from_utf8(bytes) {
        needles.push(text.to_owned());
    }
    needles
}

/// Every error a credential file can give, for every flag.
fn every_error() -> Vec<CredentialError> {
    let mut errors = Vec::new();
    for flag in [
        CredentialFlag::Ca,
        CredentialFlag::Cert,
        CredentialFlag::Key,
        CredentialFlag::Pkcs11Module,
        CredentialFlag::Pkcs11Token,
        CredentialFlag::Pkcs11Object,
        CredentialFlag::Pkcs11PinFile,
    ] {
        for problem in [
            FileProblem::Unreadable(io::ErrorKind::PermissionDenied),
            FileProblem::OwnerUnknown(io::ErrorKind::Other),
            FileProblem::SymbolicLink,
            FileProblem::NotRegularFile,
            FileProblem::NotOwned,
            FileProblem::Mode,
            FileProblem::ModuleOwner,
            FileProblem::Writable,
            FileProblem::Changed,
            FileProblem::TooLarge,
            FileProblem::NotAbsolute,
        ] {
            errors.push(CredentialError::Io { flag, problem });
        }
        for problem in [
            ContentProblem::Framing,
            ContentProblem::NoSection,
            ContentProblem::SecondSection,
            ContentProblem::RsaPrivateKey,
            ContentProblem::EcPrivateKey,
            ContentProblem::EncryptedPrivateKey,
            ContentProblem::OtherSection,
            ContentProblem::TooManyCertificates,
            ContentProblem::Base64,
            ContentProblem::NotPkcs8,
            ContentProblem::KeyKind,
            ContentProblem::NotCertificate,
            ContentProblem::KeyNotLoadable,
            ContentProblem::PublicKeyForm,
            ContentProblem::KeyMismatch,
            ContentProblem::CertificateUnreadable,
            ContentProblem::NotTrustAnchor,
            ContentProblem::PinEmpty,
            ContentProblem::PinForm,
            ContentProblem::ModuleNotLoadable,
            ContentProblem::ModuleFailed,
            ContentProblem::TokenNotFound,
            ContentProblem::TokenNotUnique,
            ContentProblem::SessionRefused,
            ContentProblem::PinIncorrect,
            ContentProblem::PinLocked,
            ContentProblem::LoginRefused,
            ContentProblem::PrivateKeyNotFound,
            ContentProblem::PrivateKeyNotUnique,
            ContentProblem::PublicKeyNotFound,
            ContentProblem::PublicKeyNotUnique,
            ContentProblem::ObjectUnreadable,
            ContentProblem::ObjectKind,
            ContentProblem::NotForSigning,
            ContentProblem::AlwaysAuthenticate,
            ContentProblem::ObjectIdMismatch,
            ContentProblem::ProbeNotSigned,
            ContentProblem::PairMismatch,
        ] {
            errors.push(CredentialError::Refused { flag, problem });
        }
        errors.push(CredentialError::TotalWait { flag });
    }
    errors
}

// Mutants: a derived `Debug` on `ClientKey` or `CertificateChain` (the
// bytes shown); an error that formats the path or the file's bytes.
#[test]
fn no_key_byte_path_or_certificate_is_shown() {
    let fixture = fixture();
    let dir = TempDir::new();
    let pem = text(certificate(&fixture, "client_p256"), "private_key");
    let leaf = text(certificate(&fixture, "client_p256"), "certificate");
    let key_path = dir.file("SENTINEL-key-file.key", pem.as_bytes(), 0o600);
    let cert_path = dir.file("SENTINEL-cert-file.crt", leaf.as_bytes(), 0o644);
    let key = ClientKey::load(&key_path).unwrap();
    let chain = CertificateChain::load(&cert_path, CredentialFlag::Cert).unwrap();
    let der = pem_der(pem);
    // The P-256 scalar: the 32 octets after the SEC 1 version (`020101`)
    // and the OCTET STRING's header (`0420`).
    let at = der
        .windows(5)
        .position(|window| window == [0x02, 0x01, 0x01, 0x04, 0x20])
        .unwrap()
        + 5;
    let scalar = &der[at..at + 32];

    let mut needles = vec!["SENTINEL".to_owned(), dir.0.display().to_string()];
    for bytes in [pem.as_bytes(), &der, scalar, &pem_der(leaf)] {
        needles.extend(needles_of(bytes));
    }
    // A refusal built from the key file (its text, mangled) shows nothing
    // either.
    let mangled = dir.file(
        "SENTINEL-mangled.key",
        pem.replacen('\n', "\n*", 1).as_bytes(),
        0o600,
    );
    let mut errors = every_error();
    errors.push(ClientKey::load(&mangled).unwrap_err());
    errors.push(ClientKey::load(&dir.0.join("SENTINEL-missing.key")).unwrap_err());

    let mut shown = vec![
        format!("{key:?}"),
        format!("{key:#?}"),
        format!("{chain:?}"),
        format!("{chain:#?}"),
    ];
    for error in &errors {
        shown.push(format!("{error:?}"));
        shown.push(format!("{error:#?}"));
        shown.push(error.to_string());
        assert!(
            error.to_string().starts_with(match error {
                CredentialError::Io { flag, .. }
                | CredentialError::Refused { flag, .. }
                | CredentialError::TotalWait { flag } => flag.as_str(),
            }),
            "{error}"
        );
    }
    for text in &shown {
        for needle in &needles {
            assert!(!text.contains(needle.as_str()), "{text} shows {needle:?}");
        }
    }
    assert_eq!(shown[0], "ClientKey(..)");
    assert_eq!(shown[2], "CertificateChain(..)");
}

// Mutants: `zeroize` leaving the DER or its length (the wipe observed on a
// key still alive: a freed memory cannot be read without `unsafe`, so the
// wipes on drop are held by the compile-time checks of the module).
#[test]
fn a_key_is_wiped_in_place() {
    let fixture = fixture();
    let dir = TempDir::new();
    for name in ["client_ed25519", "client_p256"] {
        let pem = text(certificate(&fixture, name), "private_key");
        let mut key = load_key(&dir, pem.as_bytes()).unwrap();
        assert_eq!(held(&key), pem_der(pem), "{name}");
        assert!(key.der.iter().any(|byte| *byte != 0), "{name}");
        key.zeroize();
        assert_eq!(key.length, 0, "{name}");
        assert!(key.der.iter().all(|byte| *byte == 0), "{name}: not wiped");
    }
}

fn pin_io(problem: FileProblem) -> CredentialError {
    CredentialError::Io {
        flag: CredentialFlag::Pkcs11PinFile,
        problem,
    }
}

fn pin_refused(problem: ContentProblem) -> CredentialError {
    CredentialError::Refused {
        flag: CredentialFlag::Pkcs11PinFile,
        problem,
    }
}

// Mutants: the final newline kept in the PIN, or a second one taken; a
// control character (a CR of a CRLF line, a NUL, a tab) taken; an empty PIN
// taken; a PIN that is not UTF-8 taken.
#[test]
fn a_pin_is_one_line_of_text() {
    for (bytes, pin) in [
        (&b"1234"[..], "1234"),
        (b"1234\n", "1234"),
        (b"p\xc3\xa9 n 1", "p\u{e9} n 1"),
        (b"x\n", "x"),
    ] {
        assert_eq!(pin_text(bytes), Ok(pin), "{bytes:?}");
    }
    for (bytes, problem) in [
        (&b""[..], ContentProblem::PinEmpty),
        (b"\n", ContentProblem::PinEmpty),
        (b"1234\n\n", ContentProblem::PinForm),
        (b"12\n34", ContentProblem::PinForm),
        (b"1234\r\n", ContentProblem::PinForm),
        (b"12\t34", ContentProblem::PinForm),
        (b"12\x0034", ContentProblem::PinForm),
        (b"12\x7f34", ContentProblem::PinForm),
        (b"12\xff34", ContentProblem::PinForm),
        // The C1 controls, in UTF-8: NEL (U+0085), U+0080 and U+009F.
        (b"12\xc2\x8534", ContentProblem::PinForm),
        (b"\xc2\x80", ContentProblem::PinForm),
        (b"12\xc2\x9f\n", ContentProblem::PinForm),
    ] {
        assert_eq!(pin_text(bytes), Err(problem), "{bytes:?}");
    }
}

// Mutants: the PIN file read without the key file's owner and mode checks,
// or following a link; its cap off by one; a refusal or the PIN's `Debug`
// that shows the PIN or the path.
#[test]
fn the_pin_file_is_read_as_the_key_file() {
    let dir = TempDir::new();
    let path = dir.file("SENTINEL-pin", b"SENTINEL-pin-7f3a\n", 0o600);
    let pin = read_pin(&path).unwrap();
    let shown = [format!("{pin:?}"), format!("{pin:#?}")];
    for mode in [0o644, 0o640, 0o400, 0o4600] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            read_pin(&path).unwrap_err(),
            pin_io(FileProblem::Mode),
            "{mode:o}"
        );
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.0.join("SENTINEL-link");
    symlink(&path, &link).unwrap();
    assert_eq!(
        read_pin(&link).unwrap_err(),
        pin_io(FileProblem::SymbolicLink)
    );
    let at_cap = dir.file("cap", &[b'7'; MAX_PIN_FILE_BYTES], 0o600);
    assert!(read_pin(&at_cap).is_ok());
    let over = dir.file("over", &[b'7'; MAX_PIN_FILE_BYTES + 1], 0o600);
    assert_eq!(read_pin(&over).unwrap_err(), pin_io(FileProblem::TooLarge));
    let two = dir.file("SENTINEL-two", b"SENTINEL-pin-7f3a\nx\n", 0o600);
    let empty = dir.file("empty", b"", 0o600);
    let errors = [
        read_pin(&two).unwrap_err(),
        read_pin(&empty).unwrap_err(),
        read_pin(&dir.0.join("SENTINEL-missing")).unwrap_err(),
    ];
    assert_eq!(errors[0], pin_refused(ContentProblem::PinForm));
    assert_eq!(errors[1], pin_refused(ContentProblem::PinEmpty));
    let mut shown = shown.to_vec();
    for error in &errors {
        shown.extend([format!("{error:?}"), error.to_string()]);
        assert!(error.to_string().starts_with("--pkcs11-pin-file: "));
    }
    for text in &shown {
        for needle in ["SENTINEL", "7f3a"] {
            assert!(!text.contains(needle), "{text} shows {needle:?}");
        }
    }
}

// Mutants: the owner check dropped or made root-only or user-only; the
// group or the others' write bit taken; the regular-file check dropped.
#[test]
fn the_module_is_owned_by_root_or_the_user_and_written_by_no_other() {
    let user = 1000;
    for (is_file, uid, mode) in [
        (true, ROOT_UID, 0o644),
        (true, user, 0o644),
        (true, user, 0o755),
        (true, user, 0o700),
        (true, ROOT_UID, 0o4755),
        (true, user, 0o444),
    ] {
        assert_eq!(
            module_check(is_file, uid, mode, user),
            Ok(()),
            "{uid} {mode:o}"
        );
    }
    for (is_file, uid, mode, problem) in [
        (false, user, 0o644, FileProblem::NotRegularFile),
        (true, user + 1, 0o644, FileProblem::ModuleOwner),
        (true, 65534, 0o644, FileProblem::ModuleOwner),
        (true, user, 0o664, FileProblem::Writable),
        (true, user, 0o646, FileProblem::Writable),
        (true, ROOT_UID, 0o666, FileProblem::Writable),
        (true, ROOT_UID, 0o620, FileProblem::Writable),
        (true, ROOT_UID, 0o602, FileProblem::Writable),
    ] {
        assert_eq!(
            module_check(is_file, uid, mode, user),
            Err(problem),
            "{uid} {mode:o}"
        );
    }
}

// Mutants: the module's link check dropped; its metadata checked on the
// path only or the opened file only (they cannot differ without a race).
#[test]
fn the_module_file_is_checked_before_it_is_loaded() {
    let module_io = |problem| CredentialError::Io {
        flag: CredentialFlag::Pkcs11Module,
        problem,
    };
    let dir = TempDir::new();
    let path = dir.file("module.so", b"not a module", 0o644);
    assert_eq!(check_module(&path), Ok(()));
    for mode in [0o664, 0o646, 0o666] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            check_module(&path),
            Err(module_io(FileProblem::Writable)),
            "{mode:o}"
        );
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let link = dir.0.join("link.so");
    symlink(&path, &link).unwrap();
    assert_eq!(
        check_module(&link),
        Err(module_io(FileProblem::SymbolicLink))
    );
    let directory = dir.0.join("directory.so");
    fs::create_dir(&directory).unwrap();
    assert_eq!(
        check_module(&directory),
        Err(module_io(FileProblem::NotRegularFile))
    );
    assert_eq!(
        check_module(&dir.0.join("missing.so")),
        Err(module_io(FileProblem::Unreadable(io::ErrorKind::NotFound)))
    );
}

// Mutants: the path's form not checked, or checked after the file is
// looked at (a missing relative file would then be unreadable).
#[test]
fn a_module_path_that_is_not_absolute_is_refused_before_any_file_is_touched() {
    let not_absolute = CredentialError::Io {
        flag: CredentialFlag::Pkcs11Module,
        problem: FileProblem::NotAbsolute,
    };
    // The crate's manifest, relative to the tests' working directory: a
    // regular file the other checks would let through.
    assert!(fs::symlink_metadata("Cargo.toml").unwrap().is_file());
    for path in [
        "Cargo.toml",
        "./Cargo.toml",
        "../operator/Cargo.toml",
        "missing.so",
        "libsofthsm2.so",
        "",
    ] {
        assert_eq!(check_module(Path::new(path)), Err(not_absolute), "{path:?}");
    }
    assert_eq!(
        not_absolute.to_string(),
        "--pkcs11-module: the path is not absolute: the module is never searched for"
    );
}
