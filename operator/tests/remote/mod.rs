//! The remote client's library (`operator/src/remote/`,
//! docs/proposals/operator-cli-remote.md, S9a): its one new dependency
//! edge, pinned in the manifest and the lock file ("TLS stack and the new
//! dependency", "Pin test"), and (Unix only, `exchange`) its instance read
//! against in-process TLS servers, and (`reads`, S9b PR 1a) the reads'
//! session: the instance read, then the command's request on the same
//! connection, and (`decisions`, S9b PR 1b-a) the decisions' two
//! connections: the review on the first, the write on the second, and
//! (`source_writes`, S9b PR 1b-b) the trust source writes: the instance
//! read, then the write, on one connection, and (`keyset_writes`, S9b PR
//! 2b) the keyset version writes, the same way, and (`policy_writes`, S9b
//! PR 3) the instance security policy's toggle, the same way, and
//! (`egress_writes`, S9b PR 4b) the egress allowlist writes, the same way,
//! and (`role_writes`, S9b PR 5b) the role binding writes, the same way,
//! and (`operator_writes`, S9b PR 5c) the operator disable and the
//! credential revocation, the same way, and (`enroll_writes`, S9b PR 5d)
//! the enrollment and the credential add, the same way, and their
//! `--public-key` file, and (`resource_server_writes`, S10b-1) the resource
//! server writes, the same way, and (`tenant_assignment_writes`, S10b-2)
//! the tenant assignment writes, the same way, and (`action_writes`,
//! S10b-3) the action writes, the same way, and (`checker_writes`,
//! S10b-4) the checker identity writes, the same way, and
//! (`tenant_writes`, S10b-5) the tenant writes, the same way, and
//! (`principal_writes`, S10b-6) the principal writes, the same way, and
//! (`service_writes`, S10b-7) the service identity writes, the same way,
//! and (`binding_writes`, S10b-8) the principal binding writes, the same
//! way, and (`grant_writes`, S10b-10) the service grant writes and their
//! list-set writes, the same way, and (`keyset_parent_writes`, IR-052) the
//! trust keyset writes, the same way, and (`issuer_key_writes`, the M2
//! decision record) the issuer key writes, the same way.

#[cfg(unix)]
mod action_writes;
#[cfg(unix)]
mod binding_writes;
#[cfg(unix)]
mod checker_writes;
#[cfg(unix)]
mod decisions;
#[cfg(unix)]
mod egress_writes;
#[cfg(unix)]
mod enroll_writes;
#[cfg(unix)]
pub(crate) mod exchange;
#[cfg(unix)]
mod grant_writes;
#[cfg(unix)]
mod issuer_key_writes;
#[cfg(unix)]
mod keyset_parent_writes;
#[cfg(unix)]
mod keyset_writes;
#[cfg(unix)]
mod operator_writes;
#[cfg(unix)]
mod policy_writes;
#[cfg(unix)]
mod principal_writes;
#[cfg(unix)]
mod reads;
#[cfg(unix)]
mod resource_server_writes;
#[cfg(unix)]
mod role_writes;
#[cfg(unix)]
mod service_writes;
#[cfg(unix)]
mod source_writes;
#[cfg(unix)]
mod tenant_assignment_writes;
#[cfg(unix)]
mod tenant_writes;

use std::{fs, path::Path};

/// The workspace's root, above this package.
fn workspace_root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
}

/// The lines of `manifest` that are not comments, their whitespace
/// collapsed.
fn code_lines(manifest: &str) -> impl Iterator<Item = String> + '_ {
    manifest
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// The operator's manifest names `rustls` on exactly the approved line,
/// without `tls12` (the client offers TLS 1.3 alone), `logging` or
/// `prefer-post-quantum`, and names no async runtime, no other TLS or HTTP
/// crate, no `ring`, no PEM reader and no root store; the lock file has
/// one `rustls` package, and the operator's entry lists exactly its seven
/// edges, `rustls` among them (and `aws-lc-rs`, the recovery pair's direct
/// edge, docs/proposals/recovery-hybrid-key.md, PR 1a; and `cryptoki`, the
/// PKCS#11 key source's, docs/proposals/operator-cli-pkcs11.md), and no
/// `tokio-rustls`. (The service's own
/// pin test, `the_tls_acceptor_dependency_is_pinned_in_the_service_manifest_only`,
/// checks that the operator still has no `tokio-rustls` line.)
// Mutants: a feature added to the line (`tls12`, `logging`,
// `prefer-post-quantum`, `ring`) or its version changed; a second line
// naming `rustls`; a `tokio`, `hyper`, `ureq`, `ring` or `webpki-roots`
// line; an edge added to the operator's lock entry.
#[test]
fn the_tls_dependency_is_pinned_in_the_operator_manifest() {
    let root = workspace_root();
    let manifest = fs::read_to_string(root.join("operator/Cargo.toml")).unwrap();
    let rustls: Vec<String> = code_lines(&manifest)
        .filter(|line| line.contains("rustls"))
        .collect();
    assert_eq!(
        rustls,
        [
            r#"rustls = { version = "0.23.46", default-features = false, features = ["aws-lc-rs", "std"] }"#
        ],
    );
    for line in code_lines(&manifest) {
        for name in [
            "tokio",
            "hyper",
            "ureq",
            "reqwest",
            "ring",
            "webpki-roots",
            "rustls-pemfile",
            "native-tls",
            "openssl",
        ] {
            assert!(
                !line.starts_with(name),
                "{name} is a dependency of the operator: {line}"
            );
        }
    }

    let lock = fs::read_to_string(root.join("Cargo.lock")).unwrap();
    assert_eq!(lock.matches("name = \"rustls\"\n").count(), 1);
    let operator_entry = lock
        .split("[[package]]")
        .find(|entry| entry.contains("name = \"skyoauth-operator\"\n"))
        .unwrap();
    let dependencies = operator_entry
        .split_once("dependencies = [\n")
        .map(|(_, list)| list)
        .and_then(|list| list.split_once(']'))
        .map(|(list, _)| list)
        .unwrap();
    let edges: Vec<&str> = dependencies.lines().map(str::trim).collect();
    assert_eq!(
        edges,
        [
            "\"aws-lc-rs\",",
            "\"cryptoki\",",
            "\"ed25519-dalek\",",
            "\"rustls\",",
            "\"serde_json\",",
            "\"sha2\",",
            "\"zeroize\","
        ]
    );
    assert!(!operator_entry.contains("tokio-rustls"));

    // The PKCS#11 key source's line, with no feature, and the four
    // packages it locks (docs/proposals/operator-cli-pkcs11.md,
    // "Dependency").
    let cryptoki: Vec<String> = code_lines(&manifest)
        .filter(|line| line.starts_with("cryptoki") || line.starts_with("secrecy"))
        .collect();
    assert_eq!(cryptoki, [r#"cryptoki = "0.12""#]);
    for (name, version) in [
        ("cryptoki", "0.12.1"),
        ("cryptoki-sys", "0.5.0"),
        ("libloading", "0.8.9"),
        ("secrecy", "0.10.3"),
    ] {
        assert_eq!(
            lock.matches(&format!("name = \"{name}\"\n")).count(),
            1,
            "{name}"
        );
        assert!(
            lock.contains(&format!("name = \"{name}\"\nversion = \"{version}\"\n")),
            "{name} {version}"
        );
    }
}
