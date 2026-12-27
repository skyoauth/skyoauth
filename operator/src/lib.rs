//! The skyoauth workstation operator library (`skyoauth-operator`; ADR-013
//! item 6, ADR-017 item 7, tasks T13.10).
//!
//! This first part holds the formats the workstation shares with the
//! service:
//!
//! - [`recovery::RecoveryPublicKey`]: the raw 32-byte Ed25519 recovery
//!   public key, with the service's checks in the service's order (32
//!   bytes, decodable, canonically encoded, not of small order) and its
//!   messages;
//! - [`recovery::parse_challenge`] and [`recovery::check_challenge`]: the
//!   recovery challenge `M` the service issues, read strictly and compared
//!   byte for byte with its canonical re-encoding, then checked against
//!   the operator's expectations and clock;
//! - [`recovery::sign_challenge`] and [`recovery::verify_response`]: the
//!   signature of a checked challenge by a [`recovery::RecoverySigner`]
//!   ([`recovery::SoftwareSigner`] for a seed held in memory), checked
//!   before it is returned as the service checks it at the restore;
//! - [`identity::public_identity_of_spki`]: the canonical public identity
//!   `spki-sha256:<hex>` of a DER `SubjectPublicKeyInfo`;
//! - `local`: the wire codec of the service's deployment-local transport,
//!   its request lines and its replies, pinned by
//!   `tests/conformance/fixtures/_wire/local_transport.v1.json`, on every
//!   platform; and, Unix only, its client;
//! - `remote`: the first part of the D3 provisioning client (S9a of
//!   `docs/proposals/operator-cli-remote.md`): the values of its connection
//!   flags and, Unix only, the checked reading of its client key and
//!   certificate files. No socket and no TLS code yet.
//!
//! The package's binary, `skyoauth-operator` (`src/bin/`), checks a
//! challenge artifact and a signed response offline, reading no socket
//! (see `docs/proposals/operator-cli-artifacts.md`), and, on the service's
//! host, bootstraps, issues a challenge, previews, restores and reads the
//! recovery state over the deployment-local socket with [`local`]'s client
//! (see `docs/proposals/operator-cli-online.md`).
//!
//! The crate does not depend on `skyoauth-service`: it builds and tests on
//! Linux without a server or a database (ADR-017 item 15; macOS and Windows
//! are deferred for the first release). Each format is reimplemented here
//! and pinned, on both sides, by the
//! fixture files under `tests/conformance/fixtures/_recovery/`: this crate's
//! `operator` test target checks every case, and the `pg` target of
//! `skyoauth-scenarios` feeds the same cases to the service.
//!
//! [`recovery`] also holds the primitives of the hybrid recovery key,
//! ML-DSA-87 and ECDSA P-384 (docs/proposals/recovery-hybrid-key.md): its
//! public encoding, signature encoding and verifier, its identity, its
//! signer from seeds, the parsers of its key file and public key file, and
//! the generation of a new one.
//!
//! Outside `local`'s client and `remote`'s credential files, no I/O or
//! clock is used: a time is always the caller's. Ed25519 signing is
//! deterministic; the random sources are the hybrid pair's signer,
//! [`recovery::PairSigner`], which signs with hedged randomness from the
//! operating system (the owner's exception for the recovery signer,
//! 2026-12-12), and [`recovery::generate_key`] (`keygen`, ruled
//! 2026-12-19). The client connects to a socket and bounds its
//! waits with the monotonic clock; `remote` reads the files it is named,
//! and writes none.

#![forbid(unsafe_code)]

pub mod identity;
pub mod local;
pub mod recovery;
pub mod remote;
mod text;
