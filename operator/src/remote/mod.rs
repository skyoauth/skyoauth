//! The D3 provisioning client's configuration and client credential
//! (`docs/proposals/operator-cli-remote.md`, S9a): the first part of the
//! `remote` command family, which will call the admin API over mutual TLS
//! with the workstation operator's credential. This part opens no socket
//! and has no TLS code: it parses the connection flags' values and reads
//! the client's credential files, every check made before any connection.
//!
//! - [`config`]: `--endpoint HOST:PORT` ([`Endpoint`]), `--server-name`
//!   ([`ServerName`], the endpoint's host by default) and `--instance-id`
//!   ([`InstanceId`], a lowercase hyphenated UUID compared byte for byte),
//!   and the default waits ([`DEFAULT_TOTAL_WAIT`], [`READ_IDLE_WAIT`]).
//!   Their errors ([`ValueError`]) are usage errors, exit 2.
//! - Unix only (the first release is Linux only): the client key
//!   (`--key`, [`ClientKey`]: one PKCS#8 PEM section, an Ed25519 or ECDSA
//!   P-256 key, in a file owned by the effective user of mode 0600
//!   exactly, its bytes wiped on drop) and the certificate files
//!   (`--cert` and `--ca`, [`CertificateChain`]). A file that cannot be
//!   read as required is exit 3, a refused content exit 1
//!   ([`CredentialError`]).
//!
//! No type here shows a key, a certificate, a path, the endpoint or the
//! server name: `Debug` prints the type's name only, no value type
//! implements `Display`, and an error names its flag and the kind of its
//! failure, never a value given on the command line or a byte of a file.
//!
//! Not yet here (the next part of S9a): the TLS client (`rustls`, TLS 1.3
//! only, the `--ca` alone as trust), the provider's load of the key with
//! its byte comparison against the two canonical public key forms and
//! `keys_match` (key loading steps 4 to 6), the HTTP/1.1 client, the
//! instance binding and `remote status` itself.

pub mod config;
#[cfg(unix)]
mod credential;
#[cfg(unix)]
mod der;
#[cfg(unix)]
mod pem;

pub use config::{
    DEFAULT_TOTAL_WAIT, Endpoint, Host, InstanceId, READ_IDLE_WAIT, ServerName, ValueError,
};
#[cfg(unix)]
pub use credential::{
    CertificateChain, ClientKey, ContentProblem, CredentialError, CredentialFlag, FileProblem,
    MAX_CERTIFICATE_FILE_BYTES, MAX_CERTIFICATES, MAX_KEY_FILE_BYTES,
};
#[cfg(unix)]
pub use der::KeyKind;
