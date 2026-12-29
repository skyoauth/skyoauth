//! The admin listener's address, TLS files, trust anchor bundles and
//! connection limit (S7b-2 of `docs/proposals/s7-admin-listener.md`,
//! section 2(b), 7.2 and 7.3), parsed and validated by
//! [`AdminListenerConfig::from_lookup`].
//!
//! The parse loads the server key with the listener's provider
//! (`serve::tls::provider`); the acceptor (`serve::tls::AdminTls::new`,
//! S7b-3) builds the `ServerConfig` and the client verifier from it, and
//! refuses a key that does not match the chain's first certificate
//! ([`ListenerConfigError::ServerKeyMismatch`]). The wiring (S7b-4,
//! `admin_http::listen`, which `main` calls) calls both at start, before
//! the server connects, logs the [`ListenerNotice`]s as WARN lines and the
//! unset address as one INFO line, and refuses the start, exit 1, on an
//! error; once the HTTP listener is bound it checks the admin addresses
//! against that listener's bound address
//! ([`AdminListenerConfig::check_http_listener`]) and binds exactly
//! [`AdminListenerConfig::addrs`].
//!
//! Every error names the variable, never its value or anything read from a
//! file; an error about one trust anchor bundle also names its reference
//! (a name, not a secret: the note, 7.3).

use std::{
    collections::{HashMap, hash_map::Entry},
    ffi::OsString,
    fmt,
    net::{SocketAddr, ToSocketAddrs as _},
    path::Path,
};

use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor},
};
use tokio_rustls::rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::ParsedCertificate,
};

use super::super::serve::{ServeLimits, tls};
use super::server_key::{ServerKeyKind, server_key_kind};
use crate::audit_sink::{PemCertificatesError, pem_certificates, pem_private_key};
use crate::config_file::{MAX_FILE_SIZE, read_regular_file};
use crate::persistence::registry::is_valid_trust_anchor_ref;

/// Environment variable holding the admin listener's address, `host:port`,
/// resolved at start. Unset or empty: the admin listener is not served
/// (the deployment-local socket stays the bootstrap and recovery path), and
/// then no other variable of this module may be set. Set, it needs
/// [`TLS_CERT_FILE_VAR`], [`TLS_KEY_FILE_VAR`] and
/// [`TRUST_ANCHORS_FILE_VAR`]; the addresses it resolves to must not
/// overlap each other (a name resolving to an address and a wildcard on
/// one port, say) nor the HTTP listener's bound address (`SKYOAUTH_ADDR`),
/// and a wildcard address is a [`ListenerNotice::WildcardAddress`]. Each
/// address it resolves to is bound, and no other.
pub(crate) const ADDR_VAR: &str = "SKYOAUTH_ADMIN_ADDR";
/// Environment variable holding the path of a PEM file with the admin
/// listener's certificate chain, leaf first: `CERTIFICATE` sections only,
/// at least one, each a certificate that parses.
pub(crate) const TLS_CERT_FILE_VAR: &str = "SKYOAUTH_ADMIN_TLS_CERT_FILE";
/// Environment variable holding the path of a PEM file with the admin
/// listener's private key: exactly one `PRIVATE KEY` (PKCS#8), `EC PRIVATE
/// KEY` (SEC 1) or `RSA PRIVATE KEY` (PKCS#1) section, of a kind of
/// [`ServerKeyKind`] (ML-DSA and every other kind refused).
pub(crate) const TLS_KEY_FILE_VAR: &str = "SKYOAUTH_ADMIN_TLS_KEY_FILE";
/// Environment variable holding the path of a JSON file: one object
/// mapping each trust anchor reference (`trust_anchor_ref`, which must pass
/// `is_valid_trust_anchor_ref`) to the path of its CA bundle file, a PEM
/// file of `CERTIFICATE` sections only, at least one. From 1 to
/// [`MAX_TRUST_ANCHOR_REFERENCES`] references; no CA (subject and public
/// key) in two references' bundles; the same trust anchor (name constraints
/// included) twice in one bundle counts once, and the same CA twice in one
/// bundle with different name constraints is refused.
///
/// Advice, not a requirement: prefer client CAs (the anchors of these
/// bundles) with a P-256 or Ed25519 key. A client that knows an anchor's
/// name can send a crafted chain at the intermediate cap (3) that costs a
/// signature check against that anchor for each partial path, before it
/// is authenticated. Measured in #398 (release build, 4 vCPUs, 16 bundles
/// each holding one anchor of the name, the chain at the cap; medians, not
/// a bound): the handshake's pass costs a median of about 20 ms per call
/// with P-256 anchors, 10 ms with Ed25519, 54 ms with P-384, 90 ms with
/// P-521 and 77 ms with RSA-8192, and the pass after the handshake about
/// the same again (`docs/proposals/s7-admin-listener.md`, 7.3, "Cost").
/// These are medians of one measurement, not a latency ceiling: the
/// earlier measurement's worst case per crafted handshake, both passes,
/// was about 175 ms (P-521), and a slower or busier host costs more.
pub(crate) const TRUST_ANCHORS_FILE_VAR: &str = "SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE";
/// Environment variable holding the admin listener's connection limit, TCP
/// connections at once, handshakes included: 1 to 1024; unset or empty is
/// 64 (`ServeLimits`' default).
pub(crate) const MAX_CONNECTIONS_VAR: &str = "SKYOAUTH_ADMIN_MAX_CONNECTIONS";
/// The HTTP listener's address variable, whose bound address the admin
/// address must not overlap (read by `main`).
pub(crate) const HTTP_ADDR_VAR: &str = "SKYOAUTH_ADDR";

/// The most trust anchor references [`TRUST_ANCHORS_FILE_VAR`] may name
/// (the note, 7.3: each handshake runs one verifier per reference).
pub(crate) const MAX_TRUST_ANCHOR_REFERENCES: usize = 16;

/// What a file named by a variable, or a trust anchor bundle file, failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileProblem {
    /// It cannot be read, or is not a regular file.
    Unreadable,
    /// It is empty.
    Empty,
    /// It is larger than 1 MiB.
    TooLarge,
    /// It is not valid PEM, or holds a section of the wrong kind (a
    /// certificate file only `CERTIFICATE` sections; the key file exactly
    /// one private key section).
    InvalidPem,
    /// It holds no certificate.
    NoCertificate,
    /// It holds a certificate that cannot be parsed.
    InvalidCertificate,
}

impl fmt::Display for FileProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unreadable => "cannot be read or is not a regular file",
            Self::Empty => "is empty",
            Self::TooLarge => "is larger than 1 MiB",
            Self::InvalidPem => {
                "is not valid PEM or holds a section of the wrong kind (certificate \
                 files hold only CERTIFICATE sections, the key file exactly one PRIVATE \
                 KEY, EC PRIVATE KEY or RSA PRIVATE KEY section)"
            }
            Self::NoCertificate => "holds no certificate",
            Self::InvalidCertificate => "holds a certificate that cannot be parsed",
        })
    }
}

/// An admin listener configuration error. Messages name the variable,
/// never its value or anything read from a file but a trust anchor
/// reference that passed `is_valid_trust_anchor_ref`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ListenerConfigError {
    /// The named variable is unset or empty while another admin listener
    /// variable is set: a partial configuration. [`ADDR_VAR`] is missing
    /// when any other is set; with it, the three files are required.
    Missing(&'static str),
    /// The named variable ([`ADDR_VAR`] or [`MAX_CONNECTIONS_VAR`]) is not
    /// UTF-8. The file variables are native paths.
    NotUtf8(&'static str),
    /// [`ADDR_VAR`] does not resolve to an address.
    UnresolvableAddress,
    /// [`ADDR_VAR`] resolves to two addresses that overlap each other (the
    /// same port on the same address, or a wildcard among them on that
    /// port), so binding them all would fail or depend on `IPV6_V6ONLY`.
    OverlappingAddresses,
    /// [`ADDR_VAR`] resolves to an address on the HTTP listener's bound
    /// port that is, or overlaps, its bound address.
    HttpListenerAddress,
    /// [`MAX_CONNECTIONS_VAR`] is not a decimal integer.
    NotANumber,
    /// [`MAX_CONNECTIONS_VAR`] is outside 1 to 1024.
    MaxConnectionsOutOfRange,
    /// The file named by the variable failed.
    File(&'static str, FileProblem),
    /// The private key of [`TLS_KEY_FILE_VAR`]'s file is not of a kind of
    /// [`ServerKeyKind`] (ML-DSA, say), or cannot be parsed, or the
    /// listener's provider does not load it.
    UnsupportedServerKey,
    /// The private key of [`TLS_KEY_FILE_VAR`]'s file does not match the
    /// first certificate of [`TLS_CERT_FILE_VAR`]'s chain (found when the
    /// listener's `ServerConfig` is built, not at the parse).
    ServerKeyMismatch,
    /// [`TRUST_ANCHORS_FILE_VAR`]'s file is not one JSON object whose
    /// values are non-empty strings.
    InvalidTrustAnchors,
    /// [`TRUST_ANCHORS_FILE_VAR`]'s file names a reference twice.
    DuplicateReference,
    /// [`TRUST_ANCHORS_FILE_VAR`]'s file names no reference.
    NoReference,
    /// [`TRUST_ANCHORS_FILE_VAR`]'s file names more than
    /// [`MAX_TRUST_ANCHOR_REFERENCES`] references.
    TooManyReferences,
    /// A reference of [`TRUST_ANCHORS_FILE_VAR`]'s file fails
    /// `is_valid_trust_anchor_ref`; it is not repeated.
    InvalidReference,
    /// The bundle file of the named reference failed.
    Bundle(String, FileProblem),
    /// The same CA (subject and public key) is in the bundles of the two
    /// named references.
    SameCa(String, String),
    /// The bundle of the named reference holds the same CA (subject and
    /// public key) twice with different name constraints.
    ConflictingNameConstraints(String),
}

impl fmt::Display for ListenerConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const ANCHORS: &str = TRUST_ANCHORS_FILE_VAR;
        match self {
            Self::Missing(var) => write!(
                f,
                "{var} is not set, but other admin listener variables are; \
                 {TLS_CERT_FILE_VAR}, {TLS_KEY_FILE_VAR} and {ANCHORS} are required with \
                 {ADDR_VAR}, and no admin listener variable may be set without it"
            ),
            Self::NotUtf8(var) => write!(f, "{var} is not UTF-8"),
            Self::UnresolvableAddress => write!(
                f,
                "{ADDR_VAR} must be host:port and resolve to an address to listen on"
            ),
            Self::OverlappingAddresses => write!(
                f,
                "{ADDR_VAR} resolves to addresses that overlap each other (the same port \
                 on the same address, or a wildcard address among them on that port): \
                 each address it resolves to is bound, so they must be distinct"
            ),
            Self::HttpListenerAddress => write!(
                f,
                "{ADDR_VAR} must not be the HTTP listener's address ({HTTP_ADDR_VAR}): it \
                 resolves to an address on the same port that is, or overlaps, one of the \
                 addresses that listener is bound to"
            ),
            Self::NotANumber => write!(
                f,
                "{MAX_CONNECTIONS_VAR} must be a whole number of connections (digits only)"
            ),
            Self::MaxConnectionsOutOfRange => {
                write!(f, "{MAX_CONNECTIONS_VAR} must be from 1 to 1024")
            }
            Self::File(var, problem) => write!(f, "the file named by {var} {problem}"),
            Self::UnsupportedServerKey => write!(
                f,
                "the file named by {TLS_KEY_FILE_VAR} holds a private key the admin \
                 listener does not take (it takes Ed25519, ECDSA P-256, P-384 and P-521, \
                 and RSA of 2048 to 8192 bits; ML-DSA and every other kind are refused) \
                 or one that cannot be parsed"
            ),
            Self::ServerKeyMismatch => write!(
                f,
                "the private key in the file named by {TLS_KEY_FILE_VAR} does not match \
                 the first certificate of the chain in the file named by {TLS_CERT_FILE_VAR}"
            ),
            Self::InvalidTrustAnchors => write!(
                f,
                "the file named by {ANCHORS} must be one JSON object mapping each trust \
                 anchor reference to the path of its CA bundle file (a non-empty string)"
            ),
            Self::DuplicateReference => write!(
                f,
                "the file named by {ANCHORS} names a trust anchor reference twice"
            ),
            Self::NoReference => write!(
                f,
                "the file named by {ANCHORS} names no trust anchor reference"
            ),
            Self::TooManyReferences => write!(
                f,
                "the file named by {ANCHORS} names more than \
                 {MAX_TRUST_ANCHOR_REFERENCES} trust anchor references"
            ),
            Self::InvalidReference => write!(
                f,
                "the file named by {ANCHORS} holds a trust anchor reference that is \
                 empty, over 2048 bytes, or has a space or control character"
            ),
            Self::Bundle(reference, problem) => write!(
                f,
                "the CA bundle file of trust anchor reference {reference} (in the file \
                 named by {ANCHORS}) {problem}"
            ),
            Self::SameCa(first, second) => write!(
                f,
                "the bundles of trust anchor references {first} and {second} (in the \
                 file named by {ANCHORS}) hold the same CA (subject and public key); a \
                 CA may be in one reference's bundle only"
            ),
            Self::ConflictingNameConstraints(reference) => write!(
                f,
                "the CA bundle file of trust anchor reference {reference} (in the file \
                 named by {ANCHORS}) holds the same CA (subject and public key) twice \
                 with different name constraints"
            ),
        }
    }
}

impl std::error::Error for ListenerConfigError {}

impl ListenerConfigError {
    /// The variable the error is about: the name, never its value. A
    /// trust anchor bundle's error names [`TRUST_ANCHORS_FILE_VAR`].
    pub(crate) fn variable(&self) -> &'static str {
        match self {
            Self::Missing(var) | Self::NotUtf8(var) | Self::File(var, _) => var,
            Self::UnresolvableAddress | Self::OverlappingAddresses | Self::HttpListenerAddress => {
                ADDR_VAR
            }
            Self::NotANumber | Self::MaxConnectionsOutOfRange => MAX_CONNECTIONS_VAR,
            Self::UnsupportedServerKey | Self::ServerKeyMismatch => TLS_KEY_FILE_VAR,
            Self::InvalidTrustAnchors
            | Self::DuplicateReference
            | Self::NoReference
            | Self::TooManyReferences
            | Self::InvalidReference
            | Self::Bundle(..)
            | Self::SameCa(..)
            | Self::ConflictingNameConstraints(_) => TRUST_ANCHORS_FILE_VAR,
        }
    }
}

/// What the start logs as a WARN line; the configuration is still taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListenerNotice {
    /// [`ADDR_VAR`] resolves to a wildcard address (`0.0.0.0`, `[::]`):
    /// the admin listener is for a private network only (API-001, the
    /// note's item 10).
    WildcardAddress,
}

impl fmt::Display for ListenerNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WildcardAddress => write!(
                f,
                "{ADDR_VAR} is a wildcard address: the admin listener accepts connections \
                 on every interface, and is for a private network only"
            ),
        }
    }
}

/// One trust anchor reference and the trust anchors of its CA bundle,
/// each CA once.
pub(crate) struct TrustBundle {
    reference: String,
    roots: RootCertStore,
}

impl TrustBundle {
    /// The reference, as the trust anchors file names it.
    pub(crate) fn reference(&self) -> &str {
        &self.reference
    }

    /// The bundle's trust anchors (the inner client verifier's roots).
    pub(crate) fn roots(&self) -> &RootCertStore {
        &self.roots
    }
}

/// The admin listener's validated configuration (the note, 2(b)).
///
/// `Debug` shows counts, the key's kind, the limits and the notices, never
/// an address, a path, a reference, a certificate or key material. The
/// private key's buffer is not wiped, as the audit sink's is not.
pub(crate) struct AdminListenerConfig {
    addrs: Vec<SocketAddr>,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    server_key_kind: ServerKeyKind,
    trust_anchors: Vec<TrustBundle>,
    limits: ServeLimits,
    notices: Vec<ListenerNotice>,
}

impl fmt::Debug for AdminListenerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminListenerConfig")
            .field("addresses", &self.addrs.len())
            .field("server_chain", &self.server_chain.len())
            .field("server_key_kind", &self.server_key_kind)
            .field("trust_anchor_references", &self.trust_anchors.len())
            .field("limits", &self.limits)
            .field("notices", &self.notices)
            .finish_non_exhaustive()
    }
}

impl AdminListenerConfig {
    /// Reads the configuration through `lookup`, which maps a variable name
    /// to its value (an empty value counts as unset), and the files it
    /// names from the file system, once each. [`ADDR_VAR`] is resolved with
    /// the system resolver, which blocks: call it before serving, or off
    /// the runtime's workers. The addresses it resolves to are checked
    /// against each other here and against the HTTP listener's bound
    /// address later, once that listener is bound
    /// ([`AdminListenerConfig::check_http_listener`]).
    ///
    /// `Ok(None)`: no admin listener variable is set, and the admin
    /// listener is not served.
    ///
    /// # Errors
    ///
    /// A [`ListenerConfigError`] naming the variable, never its value: a
    /// partial configuration, an address that does not resolve or resolves
    /// to addresses that overlap each other, a connection limit outside its
    /// bounds, a file that cannot be read or parsed, a server key of a kind
    /// outside [`ServerKeyKind`], or trust anchors that break the rules of
    /// [`TRUST_ANCHORS_FILE_VAR`].
    pub(crate) fn from_lookup(
        lookup: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Option<Self>, ListenerConfigError> {
        Self::from_lookup_with(lookup, read_regular_file, |addr| {
            addr.to_socket_addrs().ok().map(Iterator::collect)
        })
    }

    /// [`AdminListenerConfig::from_lookup`] with the file reader and the
    /// resolver passed in: `None` from `read` means the file cannot be read
    /// (a reader returns at most one byte more than 1 MiB; more is refused
    /// as too large), and `None` from `resolve` that the address does not
    /// resolve.
    pub(in crate::admin_http) fn from_lookup_with(
        lookup: impl Fn(&str) -> Option<OsString>,
        read: impl Fn(&Path) -> Option<Vec<u8>>,
        resolve: impl Fn(&str) -> Option<Vec<SocketAddr>>,
    ) -> Result<Option<Self>, ListenerConfigError> {
        let get = |var| lookup(var).filter(|value: &OsString| !value.is_empty());
        let addr = get(ADDR_VAR);
        let cert_file = get(TLS_CERT_FILE_VAR);
        let key_file = get(TLS_KEY_FILE_VAR);
        let anchors_file = get(TRUST_ANCHORS_FILE_VAR);
        let max_connections = get(MAX_CONNECTIONS_VAR);

        let Some(addr) = addr else {
            let others = [&cert_file, &key_file, &anchors_file, &max_connections];
            return match others.iter().any(|value| value.is_some()) {
                true => Err(ListenerConfigError::Missing(ADDR_VAR)),
                false => Ok(None),
            };
        };
        let cert_file = cert_file.ok_or(ListenerConfigError::Missing(TLS_CERT_FILE_VAR))?;
        let key_file = key_file.ok_or(ListenerConfigError::Missing(TLS_KEY_FILE_VAR))?;
        let anchors_file =
            anchors_file.ok_or(ListenerConfigError::Missing(TRUST_ANCHORS_FILE_VAR))?;

        let addr = addr
            .to_str()
            .ok_or(ListenerConfigError::NotUtf8(ADDR_VAR))?;
        let addrs = resolve(addr)
            .filter(|addrs| !addrs.is_empty())
            .ok_or(ListenerConfigError::UnresolvableAddress)?;
        // Each resolved address is bound (none resolved again), so two of
        // them that overlap would fail at the second bind or, for a
        // wildcard of one family beside an address of the other, depend on
        // `IPV6_V6ONLY` (the note's 7.5 item 5).
        if addrs
            .iter()
            .enumerate()
            .any(|(at, one)| addrs[at + 1..].iter().any(|other| overlap(one, other)))
        {
            return Err(ListenerConfigError::OverlappingAddresses);
        }
        let mut notices = Vec::new();
        if addrs
            .iter()
            .any(|addr| addr.ip().to_canonical().is_unspecified())
        {
            notices.push(ListenerNotice::WildcardAddress);
        }
        let limits = match max_connections {
            None => ServeLimits::default(),
            Some(value) => connection_limit(&value)?,
        };

        let read_file = |file: &Path| {
            let bytes = read(file).ok_or(FileProblem::Unreadable)?;
            if bytes.len() as u64 > MAX_FILE_SIZE {
                return Err(FileProblem::TooLarge);
            }
            match bytes.is_empty() {
                true => Err(FileProblem::Empty),
                false => Ok(bytes),
            }
        };
        let in_file = |var: &'static str| move |problem| ListenerConfigError::File(var, problem);

        let server_chain = read_file(Path::new(&cert_file))
            .and_then(|pem| certificates(&pem))
            .map_err(in_file(TLS_CERT_FILE_VAR))?;
        for certificate in &server_chain {
            ParsedCertificate::try_from(certificate).map_err(|_| {
                ListenerConfigError::File(TLS_CERT_FILE_VAR, FileProblem::InvalidCertificate)
            })?;
        }
        let server_key = read_file(Path::new(&key_file))
            .and_then(|pem| pem_private_key(&pem).ok_or(FileProblem::InvalidPem))
            .map_err(in_file(TLS_KEY_FILE_VAR))?;
        let server_key_kind =
            server_key_kind(&server_key).ok_or(ListenerConfigError::UnsupportedServerKey)?;
        // The listener's provider loads it, as `with_single_cert` will (a
        // key of a listed kind it refuses: a malformed one, say).
        tls::provider()
            .key_provider
            .load_private_key(server_key.clone_key())
            .map_err(|_| ListenerConfigError::UnsupportedServerKey)?;

        let anchors =
            read_file(Path::new(&anchors_file)).map_err(in_file(TRUST_ANCHORS_FILE_VAR))?;
        let trust_anchors = trust_bundles(&anchors, read_file)?;

        Ok(Some(Self {
            addrs,
            server_chain,
            server_key,
            server_key_kind,
            trust_anchors,
            limits,
            notices,
        }))
    }

    /// The resolved addresses to bind, each of them and no other, in the
    /// resolver's order; no two overlap.
    pub(crate) fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    /// Checks the addresses to bind against `http_addrs`, the HTTP
    /// listener's **bound** addresses (its `local_addr`, never its
    /// configured `SKYOAUTH_ADDR`, so an HTTP port 0 is compared as the
    /// port it was given): none may overlap one of them (the note's 2(b)).
    ///
    /// # Errors
    ///
    /// [`ListenerConfigError::HttpListenerAddress`], naming [`ADDR_VAR`].
    pub(crate) fn check_http_listener(
        &self,
        http_addrs: &[SocketAddr],
    ) -> Result<(), ListenerConfigError> {
        if self
            .addrs
            .iter()
            .any(|admin| http_addrs.iter().any(|http| overlap(admin, http)))
        {
            return Err(ListenerConfigError::HttpListenerAddress);
        }
        Ok(())
    }

    /// The server's certificate chain, leaf first, each certificate parsed
    /// once.
    pub(crate) fn server_chain(&self) -> &[CertificateDer<'static>] {
        &self.server_chain
    }

    /// The server's private key, of [`AdminListenerConfig::server_key_kind`].
    pub(crate) fn server_key(&self) -> &PrivateKeyDer<'static> {
        &self.server_key
    }

    /// The kind of [`AdminListenerConfig::server_key`] (the unit tests';
    /// the acceptor loads the key whatever its kind).
    #[cfg(test)]
    pub(crate) fn server_key_kind(&self) -> ServerKeyKind {
        self.server_key_kind
    }

    /// The trust anchor bundles, sorted by reference, from 1 to
    /// [`MAX_TRUST_ANCHOR_REFERENCES`]; no CA is in two of them.
    pub(crate) fn trust_anchors(&self) -> &[TrustBundle] {
        &self.trust_anchors
    }

    /// The serve loop's limits: the defaults, with [`MAX_CONNECTIONS_VAR`]'s
    /// connection limit.
    pub(crate) fn limits(&self) -> ServeLimits {
        self.limits
    }

    /// What the start logs as WARN lines.
    pub(crate) fn notices(&self) -> &[ListenerNotice] {
        &self.notices
    }
}

/// Whether the admin address `admin` would take the address `other` (the
/// HTTP listener's, or another admin address): the same port, not 0 (an
/// ephemeral port, never shared), and the same address (an IPv4-mapped
/// IPv6 address read as IPv4) or either a wildcard of any family (`[::]`
/// can take IPv4 too). The conservative reading of the note's "not
/// `SKYOAUTH_ADDR`'s address".
fn overlap(admin: &SocketAddr, other: &SocketAddr) -> bool {
    let (admin_ip, other_ip) = (admin.ip().to_canonical(), other.ip().to_canonical());
    admin.port() != 0
        && admin.port() == other.port()
        && (admin_ip == other_ip || admin_ip.is_unspecified() || other_ip.is_unspecified())
}

/// [`MAX_CONNECTIONS_VAR`] as the serve loop's limits, within the bounds of
/// `ServeLimits::with_max_connections` (1 to 1024).
fn connection_limit(value: &OsString) -> Result<ServeLimits, ListenerConfigError> {
    let text = value
        .to_str()
        .ok_or(ListenerConfigError::NotUtf8(MAX_CONNECTIONS_VAR))?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ListenerConfigError::NotANumber);
    }
    // Digits only: the one parse failure left is a number past `usize`.
    let number: usize = text
        .parse()
        .map_err(|_| ListenerConfigError::MaxConnectionsOutOfRange)?;
    ServeLimits::default()
        .with_max_connections(number)
        .map_err(|_| ListenerConfigError::MaxConnectionsOutOfRange)
}

/// The certificates of a PEM file that holds only `CERTIFICATE` sections,
/// at least one, read by the audit sink's decoder.
fn certificates(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, FileProblem> {
    pem_certificates(pem).map_err(|error| match error {
        PemCertificatesError::InvalidPem => FileProblem::InvalidPem,
        PemCertificatesError::NoCertificate => FileProblem::NoCertificate,
    })
}

/// The entries of the trust anchors file, in file order, a reference given
/// twice kept twice (a map type would keep one of them silently).
struct Entries(Vec<(String, String)>);

impl<'de> Deserialize<'de> for Entries {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EntriesVisitor;

        impl<'de> Visitor<'de> for EntriesVisitor {
            type Value = Entries;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object whose values are strings")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Entries, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry::<String, String>()? {
                    entries.push(entry);
                }
                Ok(Entries(entries))
            }
        }

        deserializer.deserialize_map(EntriesVisitor)
    }
}

/// The trust anchor bundles of the trust anchors file `json`, each bundle
/// file read by `read_file`, sorted by reference (the note, 7.3).
fn trust_bundles(
    json: &[u8],
    read_file: impl Fn(&Path) -> Result<Vec<u8>, FileProblem>,
) -> Result<Vec<TrustBundle>, ListenerConfigError> {
    let Entries(mut entries) =
        serde_json::from_slice(json).map_err(|_| ListenerConfigError::InvalidTrustAnchors)?;
    if entries.iter().any(|(_, file)| file.is_empty()) {
        return Err(ListenerConfigError::InvalidTrustAnchors);
    }
    if entries.is_empty() {
        return Err(ListenerConfigError::NoReference);
    }
    if entries.len() > MAX_TRUST_ANCHOR_REFERENCES {
        return Err(ListenerConfigError::TooManyReferences);
    }
    if !entries
        .iter()
        .all(|(reference, _)| is_valid_trust_anchor_ref(reference))
    {
        return Err(ListenerConfigError::InvalidReference);
    }
    entries.sort_by(|(left, _), (right, _)| left.cmp(right));
    if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(ListenerConfigError::DuplicateReference);
    }

    // Each CA (its subject and public key: "the same CA" of Q14, across
    // references) to the index of the bundle that holds it and the name
    // constraints it came with there.
    type Ca = (Vec<u8>, Vec<u8>);
    type Owner = (usize, Option<Vec<u8>>);
    let mut owners: HashMap<Ca, Owner> = HashMap::new();
    let mut bundles: Vec<TrustBundle> = Vec::with_capacity(entries.len());
    for (index, (reference, file)) in entries.into_iter().enumerate() {
        let in_bundle = |problem| ListenerConfigError::Bundle(reference.clone(), problem);
        let pem = read_file(Path::new(&file)).map_err(in_bundle)?;
        let mut roots = RootCertStore::empty();
        for certificate in certificates(&pem).map_err(in_bundle)? {
            let mut one = RootCertStore::empty();
            one.add(certificate)
                .map_err(|_| in_bundle(FileProblem::InvalidCertificate))?;
            let anchor = one.roots.pop().expect("the anchor just added");
            let ca = (
                anchor.subject.as_ref().to_vec(),
                anchor.subject_public_key_info.as_ref().to_vec(),
            );
            let constraints = anchor
                .name_constraints
                .as_ref()
                .map(|constraints| constraints.as_ref().to_vec());
            match owners.entry(ca) {
                Entry::Vacant(vacant) => {
                    vacant.insert((index, constraints));
                    roots.roots.push(anchor);
                }
                // Twice in one bundle: the same whole trust anchor (subject,
                // public key and name constraints) counts once. The same CA
                // with other name constraints is refused: keeping either
                // would depend on the file's order, and dropping one would
                // drop its constraints silently.
                Entry::Occupied(owner) if owner.get().0 == index => {
                    if owner.get().1 != constraints {
                        return Err(ListenerConfigError::ConflictingNameConstraints(reference));
                    }
                }
                Entry::Occupied(owner) => {
                    return Err(ListenerConfigError::SameCa(
                        bundles[owner.get().0].reference.clone(),
                        reference,
                    ));
                }
            }
        }
        bundles.push(TrustBundle { reference, roots });
    }
    Ok(bundles)
}

#[cfg(test)]
mod tests {
    use tokio_rustls::rustls::pki_types::{TrustAnchor, pem::PemObject as _};

    use super::*;
    use crate::audit_sink::test_acceptor::Fixture;

    const ADDR: &str = "10.0.0.5:9443";
    const CERT_FILE: &str = "/etc/admin/cert-file-marker.pem";
    const KEY_FILE: &str = "/etc/admin/key-file-marker.pem";
    const ANCHORS_FILE: &str = "/etc/admin/anchors-file-marker.json";
    const BUNDLE_A: &str = "/etc/admin/bundle-a-marker.pem";
    const BUNDLE_B: &str = "/etc/admin/bundle-b-marker.pem";

    /// The variables, files and HTTP listener addresses of one parse.
    struct Setup {
        vars: Vec<(&'static str, OsString)>,
        files: HashMap<String, Vec<u8>>,
        http: Vec<SocketAddr>,
    }

    impl Setup {
        /// A full configuration: the `server_localhost` chain (the leaf,
        /// then the server CA) and key, and the references `ops-a` (the
        /// client CA) and `ops-b` (the unrelated CA); the HTTP listener on
        /// `127.0.0.1:8080`.
        fn full() -> Self {
            let fixture = Fixture::load();
            let chain = fixture.certificate("server_localhost") + &fixture.certificate("server_ca");
            Self {
                vars: vec![
                    (ADDR_VAR, ADDR.into()),
                    (TLS_CERT_FILE_VAR, CERT_FILE.into()),
                    (TLS_KEY_FILE_VAR, KEY_FILE.into()),
                    (TRUST_ANCHORS_FILE_VAR, ANCHORS_FILE.into()),
                ],
                files: HashMap::new(),
                http: vec!["127.0.0.1:8080".parse().unwrap()],
            }
            .file(CERT_FILE, chain)
            .file(KEY_FILE, fixture.private_key("server_localhost"))
            .file(BUNDLE_A, fixture.certificate("client_ca"))
            .file(BUNDLE_B, fixture.certificate("unrelated_ca"))
            .anchors(&[("ops-a", BUNDLE_A), ("ops-b", BUNDLE_B)])
        }

        fn set(mut self, var: &'static str, value: impl Into<OsString>) -> Self {
            self.vars.retain(|(name, _)| *name != var);
            self.vars.push((var, value.into()));
            self
        }

        fn unset(mut self, var: &'static str) -> Self {
            self.vars.retain(|(name, _)| *name != var);
            self
        }

        fn file(mut self, name: &str, bytes: impl Into<Vec<u8>>) -> Self {
            self.files.insert(name.to_owned(), bytes.into());
            self
        }

        fn http(mut self, addrs: &[&str]) -> Self {
            self.http = addrs.iter().map(|addr| addr.parse().unwrap()).collect();
            self
        }

        /// The trust anchors file: one JSON object of `entries`, in order,
        /// a reference given twice written twice.
        fn anchors(self, entries: &[(&str, &str)]) -> Self {
            let members: Vec<String> = entries
                .iter()
                .map(|(reference, file)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(reference).unwrap(),
                        serde_json::to_string(file).unwrap()
                    )
                })
                .collect();
            self.file(ANCHORS_FILE, format!("{{{}}}", members.join(",")))
        }

        /// The parse, then, of a configuration, the check against the
        /// HTTP listener's addresses.
        fn parse(&self) -> Result<Option<AdminListenerConfig>, ListenerConfigError> {
            let config = AdminListenerConfig::from_lookup_with(
                |var| {
                    self.vars
                        .iter()
                        .find(|(name, _)| *name == var)
                        .map(|(_, value)| value.clone())
                },
                |file| self.files.get(file.to_str()?).cloned(),
                resolve,
            )?;
            if let Some(config) = &config {
                config.check_http_listener(&self.http)?;
            }
            Ok(config)
        }

        fn config(&self) -> AdminListenerConfig {
            self.parse()
                .unwrap_or_else(|error| panic!("{error}"))
                .expect("a configuration")
        }

        /// The parse's error, after checking that its message names its
        /// variable and repeats no variable's value (of three bytes or
        /// more), no file's name and no line of a file's base64.
        fn refused(&self) -> ListenerConfigError {
            let error = self.parse().unwrap_err();
            let message = error.to_string();
            assert!(message.contains(error.variable()), "{message}");
            for (_, value) in &self.vars {
                let value = value.to_string_lossy();
                assert!(
                    value.len() < 3 || !message.contains(value.as_ref()),
                    "{message} repeats {value}"
                );
            }
            for (name, bytes) in &self.files {
                assert!(!message.contains(name.as_str()), "{message} names {name}");
                for line in String::from_utf8_lossy(bytes).lines() {
                    assert!(
                        line.len() < 16 || line.starts_with("-----") || !message.contains(line),
                        "{message} repeats a file's line"
                    );
                }
            }
            assert!(!message.contains("marker"), "{message}");
            assert!(!message.contains('\u{fffd}'), "{message}");
            error
        }
    }

    /// The tests' resolver: names of several addresses, a name that
    /// resolves to nothing, and socket address literals.
    fn resolve(addr: &str) -> Option<Vec<SocketAddr>> {
        let addrs = |list: &[&str]| Some(list.iter().map(|addr| addr.parse().unwrap()).collect());
        match addr {
            "admin.internal:9443" => addrs(&["10.0.0.5:9443", "[fd00::5]:9443"]),
            "wildcard.internal:9443" => addrs(&["10.0.0.5:9443", "[::]:9443"]),
            "wildcard.internal:0" => addrs(&["10.0.0.5:0", "[::]:0"]),
            "twice.internal:9443" => addrs(&["10.0.0.5:9443", "10.0.0.5:9443"]),
            "mapped.internal:9443" => addrs(&["10.0.0.5:9443", "[::ffff:10.0.0.5]:9443"]),
            "twice.internal:0" => addrs(&["127.0.0.1:0", "127.0.0.1:0"]),
            "nothing.internal:9443" => Some(Vec::new()),
            _ => addr.parse().ok().map(|addr| vec![addr]),
        }
    }

    /// The DER of the one certificate of `pem`.
    fn der(pem: &str) -> Vec<u8> {
        CertificateDer::from_pem_slice(pem.as_bytes())
            .unwrap()
            .to_vec()
    }

    /// The trust anchor `der` makes.
    fn anchor(der: &[u8]) -> TrustAnchor<'static> {
        let mut store = RootCertStore::empty();
        store.add(CertificateDer::from(der.to_vec())).unwrap();
        store.roots.pop().unwrap()
    }

    /// `der` with the last octet of the last occurrence of `part` raised
    /// by `delta`: the length of every element is kept.
    fn changed(der: &[u8], part: &[u8], delta: u8) -> Vec<u8> {
        let at = der
            .windows(part.len())
            .rposition(|window| window == part)
            .expect("the part is in the certificate");
        let mut out = der.to_vec();
        let last = at + part.len() - 1;
        out[last] = out[last].wrapping_add(delta);
        out
    }

    /// `der` as a PEM section labelled `label`.
    fn pem(label: &str, der: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut text = String::new();
        for chunk in der.chunks(3) {
            let bits = chunk.iter().enumerate().fold(0u32, |bits, (index, byte)| {
                bits | (u32::from(*byte) << (16 - 8 * index))
            });
            for index in 0..4 {
                text.push(if index <= chunk.len() {
                    char::from(ALPHABET[((bits >> (18 - 6 * index)) & 63) as usize])
                } else {
                    '='
                });
            }
        }
        let lines: Vec<&str> = text
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    }

    /// An ML-DSA PKCS#8 key (seed form) of the parameter set whose OID ends
    /// in `last` (0x11 to 0x13: ML-DSA-44, -65 and -87, FIPS 204).
    fn ml_dsa_key(last: u8) -> Vec<u8> {
        let mut der = vec![
            0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
            0x03, 0x04, 0x03, last, 0x04, 0x22, 0x80, 0x20,
        ];
        der.extend([0x42; 32]);
        der
    }

    /// No variable, or only empty ones: not served.
    #[test]
    fn an_unset_address_is_not_served() {
        let none = Setup {
            vars: Vec::new(),
            files: HashMap::new(),
            http: Vec::new(),
        };
        assert!(none.parse().unwrap().is_none());
        let empty = [
            ADDR_VAR,
            TLS_CERT_FILE_VAR,
            TLS_KEY_FILE_VAR,
            TRUST_ANCHORS_FILE_VAR,
            MAX_CONNECTIONS_VAR,
        ]
        .into_iter()
        .fold(none, |setup, var| setup.set(var, ""));
        assert!(empty.parse().unwrap().is_none());
        assert_eq!(
            [
                ADDR_VAR,
                TLS_CERT_FILE_VAR,
                TLS_KEY_FILE_VAR,
                TRUST_ANCHORS_FILE_VAR,
                MAX_CONNECTIONS_VAR
            ],
            [
                "SKYOAUTH_ADMIN_ADDR",
                "SKYOAUTH_ADMIN_TLS_CERT_FILE",
                "SKYOAUTH_ADMIN_TLS_KEY_FILE",
                "SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE",
                "SKYOAUTH_ADMIN_MAX_CONNECTIONS"
            ]
        );
    }

    /// A full configuration is read: the address, the chain, the key's
    /// kind, the bundles sorted by reference, the default limit; `Debug`
    /// shows no address, path, reference or key.
    #[test]
    fn a_full_configuration_is_read() {
        let fixture = Fixture::load();
        let config = Setup::full()
            .anchors(&[("ops-b", BUNDLE_B), ("ops-a", BUNDLE_A)])
            .config();
        assert_eq!(config.addrs(), [ADDR.parse::<SocketAddr>().unwrap()]);
        assert_eq!(
            config.server_chain(),
            [
                CertificateDer::from(der(&fixture.certificate("server_localhost"))),
                CertificateDer::from(der(&fixture.certificate("server_ca"))),
            ]
        );
        assert_eq!(
            config.server_key(),
            &PrivateKeyDer::from_pem_slice(fixture.private_key("server_localhost").as_bytes())
                .unwrap()
        );
        assert_eq!(config.server_key_kind(), ServerKeyKind::EcdsaP256);
        let references: Vec<&str> = config
            .trust_anchors()
            .iter()
            .map(TrustBundle::reference)
            .collect();
        assert_eq!(references, ["ops-a", "ops-b"]);
        for (bundle, ca) in config
            .trust_anchors()
            .iter()
            .zip(["client_ca", "unrelated_ca"])
        {
            assert_eq!(
                bundle.roots().roots,
                [anchor(&der(&fixture.certificate(ca)))],
                "{ca}"
            );
        }
        assert_eq!(config.limits(), ServeLimits::default());
        assert_eq!(
            config.limits(),
            ServeLimits::default().with_max_connections(64).unwrap()
        );
        assert!(config.notices().is_empty());
        let debug = format!("{config:?}");
        for word in ["10.0.0.5", "9443", "ops-a", "marker", "BEGIN"] {
            assert!(!debug.contains(word), "{debug}");
        }
        assert!(debug.contains("EcdsaP256"), "{debug}");
    }

    /// With the address set, each file variable is required; without it,
    /// no other variable may be set. Each names the missing variable.
    #[test]
    fn a_partial_configuration_names_the_missing_variable() {
        for var in [TLS_CERT_FILE_VAR, TLS_KEY_FILE_VAR, TRUST_ANCHORS_FILE_VAR] {
            assert_eq!(
                Setup::full().unset(var).refused(),
                ListenerConfigError::Missing(var)
            );
            assert_eq!(
                Setup::full().set(var, "").refused(),
                ListenerConfigError::Missing(var)
            );
        }
        // The certificate file is checked first, then the key, then the
        // trust anchors.
        assert_eq!(
            Setup::full()
                .unset(TRUST_ANCHORS_FILE_VAR)
                .unset(TLS_KEY_FILE_VAR)
                .refused(),
            ListenerConfigError::Missing(TLS_KEY_FILE_VAR)
        );
        for var in [
            TLS_CERT_FILE_VAR,
            TLS_KEY_FILE_VAR,
            TRUST_ANCHORS_FILE_VAR,
            MAX_CONNECTIONS_VAR,
        ] {
            let only = Setup {
                vars: Vec::new(),
                files: HashMap::new(),
                http: Vec::new(),
            }
            .set(var, "64");
            assert_eq!(
                only.refused(),
                ListenerConfigError::Missing(ADDR_VAR),
                "{var}"
            );
        }
        assert_eq!(
            Setup::full().set(ADDR_VAR, "").refused(),
            ListenerConfigError::Missing(ADDR_VAR)
        );
        assert_eq!(
            ListenerConfigError::Missing(TLS_KEY_FILE_VAR).to_string(),
            "SKYOAUTH_ADMIN_TLS_KEY_FILE is not set, but other admin listener variables \
             are; SKYOAUTH_ADMIN_TLS_CERT_FILE, SKYOAUTH_ADMIN_TLS_KEY_FILE and \
             SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE are required with SKYOAUTH_ADMIN_ADDR, and \
             no admin listener variable may be set without it"
        );
    }

    /// The address resolves, is not the HTTP listener's, and a wildcard
    /// is a notice.
    #[cfg(unix)]
    #[test]
    fn the_address_resolves_and_is_not_the_http_listeners() {
        use ListenerConfigError::*;
        use std::os::unix::ffi::OsStringExt as _;
        for (addr, error) in [
            ("unknown.internal:9443", UnresolvableAddress),
            ("nothing.internal:9443", UnresolvableAddress),
            ("10.0.0.5", UnresolvableAddress),
            ("127.0.0.1:8080", HttpListenerAddress),
            ("[::ffff:127.0.0.1]:8080", HttpListenerAddress),
            ("0.0.0.0:8080", HttpListenerAddress),
            ("[::]:8080", HttpListenerAddress),
        ] {
            assert_eq!(Setup::full().set(ADDR_VAR, addr).refused(), error, "{addr}");
        }
        assert_eq!(
            Setup::full()
                .set(ADDR_VAR, OsString::from_vec(b"10.0.0.5:94\xff3".to_vec()))
                .refused(),
            NotUtf8(ADDR_VAR)
        );
        // A wildcard HTTP listener takes the port on every address.
        for http in ["0.0.0.0:9443", "[::]:9443"] {
            assert_eq!(
                Setup::full().http(&[http]).refused(),
                HttpListenerAddress,
                "{http}"
            );
        }
        // One of several resolved addresses is enough.
        assert_eq!(
            Setup::full()
                .set(ADDR_VAR, "admin.internal:9443")
                .http(&["[fd00::5]:9443"])
                .refused(),
            HttpListenerAddress
        );
        // One of several HTTP listener addresses is enough too, and an
        // IPv4-mapped one is read as IPv4 on the HTTP side as well.
        for http in [
            &["[::1]:8080", "127.0.0.1:8080"][..],
            &["127.0.0.1:8080", "[::1]:8080"],
            &["[::ffff:127.0.0.1]:8080"],
        ] {
            assert_eq!(
                Setup::full()
                    .set(ADDR_VAR, "127.0.0.1:8080")
                    .http(http)
                    .refused(),
                HttpListenerAddress,
                "{http:?}"
            );
        }
        // Another port, another address, or the ephemeral port.
        for (addr, http) in [
            ("127.0.0.1:8081", "127.0.0.1:8080"),
            ("10.0.0.5:8080", "127.0.0.1:8080"),
            ("127.0.0.1:0", "127.0.0.1:0"),
            ("0.0.0.0:9443", "127.0.0.1:8080"),
        ] {
            let config = Setup::full().set(ADDR_VAR, addr).http(&[http]).config();
            assert_eq!(config.addrs(), [addr.parse::<SocketAddr>().unwrap()]);
        }
        let config = Setup::full().set(ADDR_VAR, "admin.internal:9443").config();
        assert_eq!(config.addrs().len(), 2);
        assert!(config.notices().is_empty());
    }

    /// A wildcard address, of either family or among the resolved ones, is
    /// a notice naming the variable; the configuration is still taken.
    #[test]
    fn a_wildcard_address_is_a_notice() {
        for addr in [
            "0.0.0.0:9443",
            "[::]:9443",
            "[::ffff:0.0.0.0]:9443",
            "wildcard.internal:0",
        ] {
            let config = Setup::full().set(ADDR_VAR, addr).config();
            assert_eq!(
                config.notices(),
                [ListenerNotice::WildcardAddress],
                "{addr}"
            );
        }
        let notice = ListenerNotice::WildcardAddress.to_string();
        assert!(notice.starts_with(ADDR_VAR), "{notice}");
        assert!(!notice.contains("9443"), "{notice}");
    }

    /// The resolved addresses are checked against each other: each is
    /// bound, so none may overlap another (the same port on the same
    /// address, an IPv4-mapped one read as IPv4, or a wildcard among them);
    /// the ephemeral port overlaps nothing, and the addresses are kept, in
    /// the resolver's order, none dropped.
    #[test]
    fn the_addresses_do_not_overlap_each_other() {
        for addr in [
            "wildcard.internal:9443",
            "twice.internal:9443",
            "mapped.internal:9443",
        ] {
            assert_eq!(
                Setup::full().set(ADDR_VAR, addr).refused(),
                ListenerConfigError::OverlappingAddresses,
                "{addr}"
            );
        }
        for (addr, resolved) in [
            (
                "admin.internal:9443",
                &["10.0.0.5:9443", "[fd00::5]:9443"][..],
            ),
            ("twice.internal:0", &["127.0.0.1:0", "127.0.0.1:0"]),
            ("wildcard.internal:0", &["10.0.0.5:0", "[::]:0"]),
        ] {
            let config = Setup::full().set(ADDR_VAR, addr).config();
            let resolved: Vec<SocketAddr> =
                resolved.iter().map(|addr| addr.parse().unwrap()).collect();
            assert_eq!(config.addrs(), resolved, "{addr}");
        }
    }

    /// The connection limit: unset or empty is 64; 1 to 1024, digits only.
    #[cfg(unix)]
    #[test]
    fn the_connection_limit_is_bounded() {
        use ListenerConfigError::*;
        use std::os::unix::ffi::OsStringExt as _;
        for (value, limit) in [
            ("", 64),
            ("1", 1),
            ("1024", 1024),
            ("0064", 64),
            ("512", 512),
        ] {
            assert_eq!(
                Setup::full()
                    .set(MAX_CONNECTIONS_VAR, value)
                    .config()
                    .limits(),
                ServeLimits::default().with_max_connections(limit).unwrap(),
                "{value}"
            );
        }
        for (value, error) in [
            ("0", MaxConnectionsOutOfRange),
            ("1025", MaxConnectionsOutOfRange),
            ("98765432109876543210987", MaxConnectionsOutOfRange),
            ("-1", NotANumber),
            ("+64", NotANumber),
            (" 64", NotANumber),
            ("64 ", NotANumber),
            ("6e1", NotANumber),
            ("64.0", NotANumber),
        ] {
            assert_eq!(
                Setup::full().set(MAX_CONNECTIONS_VAR, value).refused(),
                error,
                "{value}"
            );
        }
        assert_eq!(
            Setup::full()
                .set(MAX_CONNECTIONS_VAR, OsString::from_vec(b"6\xff4".to_vec()))
                .refused(),
            NotUtf8(MAX_CONNECTIONS_VAR)
        );
        assert_eq!(
            MaxConnectionsOutOfRange.to_string(),
            "SKYOAUTH_ADMIN_MAX_CONNECTIONS must be from 1 to 1024"
        );
    }

    /// The certificate and key files are read as the audit sink reads its
    /// own: each failure names its variable.
    #[test]
    fn the_server_files_are_read_as_the_audit_sinks() {
        use FileProblem::*;
        let fixture = Fixture::load();
        let cert = fixture.certificate("server_localhost");
        let key = fixture.private_key("server_localhost");
        let not_der = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let trusted = cert.replace("CERTIFICATE", "TRUSTED CERTIFICATE");
        let encrypted = fixture.private_key("client_ed25519_encrypted");
        let two_keys = fixture.private_key("client_ed25519_two_sections");
        let large = vec![b'\n'; usize::try_from(MAX_FILE_SIZE).unwrap() + 1];
        let cases: Vec<(&str, Option<Vec<u8>>, ListenerConfigError)> = vec![
            (
                CERT_FILE,
                None,
                ListenerConfigError::File(TLS_CERT_FILE_VAR, Unreadable),
            ),
            (
                CERT_FILE,
                Some(Vec::new()),
                ListenerConfigError::File(TLS_CERT_FILE_VAR, Empty),
            ),
            (
                CERT_FILE,
                Some(large.clone()),
                ListenerConfigError::File(TLS_CERT_FILE_VAR, TooLarge),
            ),
            (
                CERT_FILE,
                Some(trusted.clone().into_bytes()),
                ListenerConfigError::File(TLS_CERT_FILE_VAR, InvalidPem),
            ),
            (
                CERT_FILE,
                Some(format!("{cert}{key}").into_bytes()),
                ListenerConfigError::File(TLS_CERT_FILE_VAR, InvalidPem),
            ),
            (
                CERT_FILE,
                Some(b"no PEM section here\n".to_vec()),
                ListenerConfigError::File(TLS_CERT_FILE_VAR, NoCertificate),
            ),
            (
                CERT_FILE,
                Some(format!("{cert}{not_der}").into_bytes()),
                ListenerConfigError::File(TLS_CERT_FILE_VAR, InvalidCertificate),
            ),
            (
                KEY_FILE,
                None,
                ListenerConfigError::File(TLS_KEY_FILE_VAR, Unreadable),
            ),
            (
                KEY_FILE,
                Some(Vec::new()),
                ListenerConfigError::File(TLS_KEY_FILE_VAR, Empty),
            ),
            (
                KEY_FILE,
                Some(large),
                ListenerConfigError::File(TLS_KEY_FILE_VAR, TooLarge),
            ),
            (
                KEY_FILE,
                Some(encrypted.into_bytes()),
                ListenerConfigError::File(TLS_KEY_FILE_VAR, InvalidPem),
            ),
            (
                KEY_FILE,
                Some(two_keys.into_bytes()),
                ListenerConfigError::File(TLS_KEY_FILE_VAR, InvalidPem),
            ),
            (
                KEY_FILE,
                Some(cert.clone().into_bytes()),
                ListenerConfigError::File(TLS_KEY_FILE_VAR, InvalidPem),
            ),
            (
                ANCHORS_FILE,
                None,
                ListenerConfigError::File(TRUST_ANCHORS_FILE_VAR, Unreadable),
            ),
            (
                ANCHORS_FILE,
                Some(Vec::new()),
                ListenerConfigError::File(TRUST_ANCHORS_FILE_VAR, Empty),
            ),
        ];
        for (index, (file, bytes, expected)) in cases.into_iter().enumerate() {
            let mut setup = Setup::full();
            match bytes {
                Some(bytes) => setup = setup.file(file, bytes),
                None => {
                    setup.files.remove(file);
                }
            }
            assert_eq!(setup.refused(), expected, "case {index}");
        }
        assert_eq!(
            ListenerConfigError::File(TLS_CERT_FILE_VAR, NoCertificate).to_string(),
            "the file named by SKYOAUTH_ADMIN_TLS_CERT_FILE holds no certificate"
        );
    }

    /// Each listed key kind loads, in each PEM form; ML-DSA and other
    /// kinds refuse the start naming the key variable.
    #[test]
    fn the_server_key_kinds_of_the_note() {
        let fixture = Fixture::load();
        for (name, kind) in [
            ("server_localhost", ServerKeyKind::EcdsaP256),
            ("server_localhost_ed25519", ServerKeyKind::Ed25519),
            ("client_p384", ServerKeyKind::EcdsaP384),
            ("client_rsa2048", ServerKeyKind::Rsa(2048)),
            ("client_p256_sec1", ServerKeyKind::EcdsaP256),
            ("client_rsa2048_pkcs1", ServerKeyKind::Rsa(2048)),
            ("server_localhost_p521", ServerKeyKind::EcdsaP521),
            ("client_p521", ServerKeyKind::EcdsaP521),
            ("server_localhost_rsa8192", ServerKeyKind::Rsa(8192)),
            ("client_rsa8192", ServerKeyKind::Rsa(8192)),
        ] {
            let config = Setup::full()
                .file(KEY_FILE, fixture.private_key(name))
                .config();
            assert_eq!(config.server_key_kind(), kind, "{name}");
        }
        for last in [0x11, 0x12, 0x13] {
            let setup = Setup::full().file(KEY_FILE, pem("PRIVATE KEY", &ml_dsa_key(last)));
            let error = setup.refused();
            assert_eq!(error, ListenerConfigError::UnsupportedServerKey, "{last}");
            assert_eq!(error.variable(), TLS_KEY_FILE_VAR);
        }
        // The committed ML-DSA-65 server key with its own certificate
        // (`server_localhost`'s names under the server CA): a real key, its
        // chain whole, still refused.
        let error = Setup::full()
            .file(
                CERT_FILE,
                fixture.certificate("server_localhost_mldsa65") + &fixture.certificate("server_ca"),
            )
            .file(KEY_FILE, fixture.private_key("server_localhost_mldsa65"))
            .refused();
        assert_eq!(error, ListenerConfigError::UnsupportedServerKey);
        assert_eq!(error.variable(), TLS_KEY_FILE_VAR);
        // Ed448 (1.3.101.113), and an RSA key of a modulus under 2048 bits.
        let ed448 = [
            &[
                0x30, 0x43, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71,
            ][..],
            &[0x04, 0x3b, 0x04, 0x39],
            &[0x07; 57],
        ]
        .concat();
        let rsa_1024 = {
            let mut modulus = vec![0x00, 0x80];
            modulus.extend([0xa5; 127]);
            let mut body = vec![0x02, 0x01, 0x00, 0x02, 0x81, 0x81];
            body.extend(modulus);
            body.extend([0x02, 0x03, 0x01, 0x00, 0x01]);
            let mut der = vec![0x30, 0x81, u8::try_from(body.len()).unwrap()];
            der.extend(body);
            der
        };
        for (label, der) in [("PRIVATE KEY", ed448), ("RSA PRIVATE KEY", rsa_1024)] {
            assert_eq!(
                Setup::full().file(KEY_FILE, pem(label, &der)).refused(),
                ListenerConfigError::UnsupportedServerKey,
                "{label}"
            );
        }
        let message = ListenerConfigError::UnsupportedServerKey.to_string();
        assert!(
            message.contains(TLS_KEY_FILE_VAR) && message.contains("ML-DSA"),
            "{message}"
        );
    }

    /// A key of a listed kind that the listener's provider does not load is
    /// refused at the parse: an RSA key of 2048 bits whose other fields are
    /// not its own, and a P-256 key whose scalar is zero.
    #[test]
    fn the_provider_loads_the_server_key() {
        let rsa = {
            let mut modulus = vec![0x00, 0x80];
            modulus.extend([0xa5; 255]);
            let mut body = vec![0x02, 0x01, 0x00, 0x02, 0x82, 0x01, 0x01];
            body.extend(modulus);
            for _ in 0..7 {
                body.extend([0x02, 0x03, 0x01, 0x00, 0x01]);
            }
            let length = u16::try_from(body.len()).unwrap().to_be_bytes();
            [&[0x30, 0x82, length[0], length[1]][..], &body].concat()
        };
        let zero_scalar = {
            let mut der = vec![0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
            der.extend([0; 32]);
            der.extend([
                0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ]);
            der
        };
        for (label, der, kind) in [
            ("RSA PRIVATE KEY", rsa, ServerKeyKind::Rsa(2048)),
            ("EC PRIVATE KEY", zero_scalar, ServerKeyKind::EcdsaP256),
        ] {
            let key = PrivateKeyDer::from_pem_slice(pem(label, &der).as_bytes()).unwrap();
            assert_eq!(server_key_kind(&key), Some(kind), "{label}");
            assert_eq!(
                Setup::full().file(KEY_FILE, pem(label, &der)).refused(),
                ListenerConfigError::UnsupportedServerKey,
                "{label}"
            );
        }
    }

    /// A PKCS#8 key of version 0 that carries the `[1] publicKey` of
    /// version 1 is refused, naming the key variable: `client_ed25519`'s
    /// key with its own public key appended.
    ///
    /// This test passes even with the kind check's version 0 refusal
    /// mutated away: `aws-lc-rs` refuses that encoding too when the key is
    /// loaded. `server_key`'s `each_form_is_read_whole` is the test that
    /// isolates the kind check.
    #[test]
    fn a_version_0_key_with_a_public_key_is_refused() {
        let fixture = Fixture::load();
        let key = PrivateKeyDer::from_pem_slice(fixture.private_key("client_ed25519").as_bytes())
            .unwrap();
        let der = key.secret_der();
        // The RFC 8410 form: version 0, id-Ed25519, the 32-octet seed.
        assert_eq!(der.len(), 48);
        assert_eq!(&der[..5], &[0x30, 0x2e, 0x02, 0x01, 0x00]);
        let certificate =
            CertificateDer::from_pem_slice(fixture.certificate("client_ed25519").as_bytes())
                .unwrap();
        let spki = ParsedCertificate::try_from(&certificate)
            .unwrap()
            .subject_public_key_info();
        let public = &spki.as_ref()[spki.as_ref().len() - 32..];
        let mut body = der[2..].to_vec();
        body.extend([0x81, 0x21, 0x00]);
        body.extend(public);
        let with_public = |version: u8| {
            let mut body = body.clone();
            body[2] = version;
            [&[0x30, u8::try_from(body.len()).unwrap()][..], &body].concat()
        };
        assert_eq!(
            Setup::full()
                .file(KEY_FILE, pem("PRIVATE KEY", &with_public(1)))
                .config()
                .server_key_kind(),
            ServerKeyKind::Ed25519
        );
        let error = Setup::full()
            .file(KEY_FILE, pem("PRIVATE KEY", &with_public(0)))
            .refused();
        assert_eq!(error, ListenerConfigError::UnsupportedServerKey);
        assert_eq!(error.variable(), TLS_KEY_FILE_VAR);
    }

    /// The acceptor's TLS builds from a configuration whose key matches its
    /// chain's first certificate, and refuses one whose key does not,
    /// naming the key variable.
    #[test]
    fn the_server_key_must_match_the_chain() {
        let fixture = Fixture::load();
        assert!(tls::AdminTls::new(&Setup::full().config()).is_ok());
        // A real P-521 key, and an RSA key at the 8192-bit bound.
        for (name, kind) in [
            ("server_localhost_p521", ServerKeyKind::EcdsaP521),
            ("server_localhost_rsa8192", ServerKeyKind::Rsa(8192)),
        ] {
            let chain = fixture.certificate(name) + &fixture.certificate("server_ca");
            let config = Setup::full()
                .file(CERT_FILE, chain)
                .file(KEY_FILE, fixture.private_key(name))
                .config();
            assert_eq!(config.server_key_kind(), kind, "{name}");
            assert!(tls::AdminTls::new(&config).is_ok(), "{name}");
        }
        for name in [
            "client_p384",
            "server_localhost_ed25519",
            "client_p521",
            "client_rsa8192",
        ] {
            let config = Setup::full()
                .file(KEY_FILE, fixture.private_key(name))
                .config();
            let error = tls::AdminTls::new(&config).err();
            assert_eq!(
                error,
                Some(ListenerConfigError::ServerKeyMismatch),
                "{name}"
            );
        }
        let error = ListenerConfigError::ServerKeyMismatch;
        assert_eq!(error.variable(), TLS_KEY_FILE_VAR);
        assert_eq!(
            error.to_string(),
            "the private key in the file named by SKYOAUTH_ADMIN_TLS_KEY_FILE does not \
             match the first certificate of the chain in the file named by \
             SKYOAUTH_ADMIN_TLS_CERT_FILE"
        );
    }

    /// The trust anchors file is one JSON object of 1 to 16 valid
    /// references, each once, to non-empty paths; an invalid reference is
    /// never repeated.
    #[test]
    fn the_trust_anchors_file_is_checked() {
        use ListenerConfigError::*;
        for text in [
            "",
            "not json",
            "[]",
            "[\"ops-a\"]",
            "\"ops-a\"",
            "{\"ops-a\": 1}",
            "{\"ops-a\": null}",
            "{\"ops-a\": [\"/etc/a.pem\"]}",
            "{\"ops-a\": \"\"}",
            "{\"ops-a\": \"/etc/a.pem\"} {}",
        ] {
            let setup = Setup::full().file(ANCHORS_FILE, text);
            let expected = match text.is_empty() {
                true => File(TRUST_ANCHORS_FILE_VAR, FileProblem::Empty),
                false => InvalidTrustAnchors,
            };
            assert_eq!(setup.refused(), expected, "{text}");
        }
        assert_eq!(
            Setup::full().file(ANCHORS_FILE, "{}").refused(),
            NoReference
        );
        assert_eq!(
            Setup::full()
                .anchors(&[("ops-a", BUNDLE_A), ("ops-a", BUNDLE_B)])
                .refused(),
            DuplicateReference
        );
        // The same reference, escaped differently.
        assert_eq!(
            Setup::full()
                .file(
                    ANCHORS_FILE,
                    format!("{{\"ops-a\":\"{BUNDLE_A}\",\"ops\\u002da\":\"{BUNDLE_B}\"}}")
                )
                .refused(),
            DuplicateReference
        );
        let long = "r".repeat(2049);
        for reference in [
            "",
            "ops a",
            "ops\u{7}a",
            "ops\u{85}a",
            "\tops",
            long.as_str(),
        ] {
            let setup = Setup::full().anchors(&[("ops-a", BUNDLE_A), (reference, BUNDLE_B)]);
            let error = setup.refused();
            assert_eq!(error, InvalidReference, "{reference:?}");
            if !reference.is_empty() {
                assert!(!error.to_string().contains(reference), "{error}");
            }
        }
        // Other Unicode spaces and 2048 bytes pass, as in the registry.
        let at_limit = "r".repeat(2048);
        for reference in ["ops\u{a0}a", at_limit.as_str()] {
            let config = Setup::full()
                .anchors(&[("ops-a", BUNDLE_A), (reference, BUNDLE_B)])
                .config();
            assert_eq!(config.trust_anchors()[1].reference(), reference);
        }
    }

    /// 16 references are taken, 17 refused.
    #[test]
    fn at_most_16_references() {
        let client_ca = der(&Fixture::load().certificate("client_ca"));
        let subject = anchor(&client_ca).subject.as_ref().to_vec();
        let mut setup = Setup::full();
        let mut entries = Vec::new();
        for index in 0..17u8 {
            // The same key under 17 subjects: 17 CAs.
            let file = format!("/etc/admin/bundle-{index}-marker.pem");
            setup = setup.file(
                &file,
                pem("CERTIFICATE", &changed(&client_ca, &subject, index)),
            );
            entries.push((format!("ops-{index:02}"), file));
        }
        let entries: Vec<(&str, &str)> = entries
            .iter()
            .map(|(reference, file)| (reference.as_str(), file.as_str()))
            .collect();
        let config = setup.anchors(&entries[..16]).config();
        assert_eq!(config.trust_anchors().len(), MAX_TRUST_ANCHOR_REFERENCES);
        assert_eq!(MAX_TRUST_ANCHOR_REFERENCES, 16);
        let setup = Setup::full().anchors(&entries);
        assert_eq!(setup.refused(), ListenerConfigError::TooManyReferences);
        // One reference is enough.
        let config = Setup::full().anchors(&[("ops-a", BUNDLE_A)]).config();
        assert_eq!(config.trust_anchors().len(), 1);
    }

    /// Each bundle file is read as the audit sink reads its CA file: an
    /// unreadable, empty or too large file, a non-certificate PEM section,
    /// a bundle with no certificate, a certificate that does not parse, each
    /// naming the variable and the reference.
    #[test]
    fn each_bundle_is_checked_naming_its_reference() {
        use FileProblem::*;
        let fixture = Fixture::load();
        let ca = fixture.certificate("unrelated_ca");
        let key = fixture.private_key("client_p256");
        let not_der = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let large = vec![b'\n'; usize::try_from(MAX_FILE_SIZE).unwrap() + 1];
        let cases: Vec<(Option<Vec<u8>>, FileProblem)> = vec![
            (None, Unreadable),
            (Some(Vec::new()), Empty),
            (Some(large), TooLarge),
            (Some(format!("{ca}{key}").into_bytes()), InvalidPem),
            (Some(key.clone().into_bytes()), InvalidPem),
            (
                Some(
                    ca.replace("CERTIFICATE", "TRUSTED CERTIFICATE")
                        .into_bytes(),
                ),
                InvalidPem,
            ),
            (Some(b"no PEM section here\n".to_vec()), NoCertificate),
            (
                Some(format!("{ca}{not_der}").into_bytes()),
                InvalidCertificate,
            ),
        ];
        for (index, (bytes, problem)) in cases.into_iter().enumerate() {
            let mut setup = Setup::full();
            match bytes {
                Some(bytes) => setup = setup.file(BUNDLE_B, bytes),
                None => {
                    setup.files.remove(BUNDLE_B);
                }
            }
            let error = setup.refused();
            assert_eq!(
                error,
                ListenerConfigError::Bundle("ops-b".to_owned(), problem),
                "case {index}"
            );
            assert!(error.to_string().contains("ops-b"), "{error}");
        }
        assert_eq!(
            ListenerConfigError::Bundle("ops-b".to_owned(), NoCertificate).to_string(),
            "the CA bundle file of trust anchor reference ops-b (in the file named by \
             SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE) holds no certificate"
        );
    }

    /// The same CA in two references' bundles refuses the start: the same
    /// DER, and a re-issued CA (another DER, the same subject and public
    /// key). The same subject with another key, or the same key under
    /// another subject, is another CA.
    #[test]
    fn a_ca_in_two_bundles_is_refused() {
        let fixture = Fixture::load();
        let client_ca = fixture.certificate("client_ca");
        let client_der = der(&client_ca);
        let ca = anchor(&client_der);
        let subject = ca.subject.as_ref();
        let key = ca.subject_public_key_info.as_ref();
        // The last octet of the certificate is in its signature.
        let reissued = {
            let mut der = client_der.clone();
            *der.last_mut().unwrap() ^= 1;
            der
        };
        assert_ne!(reissued, client_der);
        assert_eq!(anchor(&reissued), ca);
        let other_subject = changed(&client_der, subject, 1);
        assert_ne!(anchor(&other_subject).subject, ca.subject);
        assert_eq!(
            anchor(&other_subject).subject_public_key_info,
            ca.subject_public_key_info
        );
        let other_key = changed(&client_der, key, 1);
        assert_eq!(anchor(&other_key).subject, ca.subject);
        assert_ne!(
            anchor(&other_key).subject_public_key_info,
            ca.subject_public_key_info
        );
        let unrelated = fixture.certificate("unrelated_ca");
        let refused = [
            client_ca.clone(),
            unrelated.clone() + &client_ca,
            pem("CERTIFICATE", &reissued),
            unrelated.clone() + &pem("CERTIFICATE", &reissued),
        ];
        for (index, bundle_b) in refused.into_iter().enumerate() {
            let setup = Setup::full().file(BUNDLE_B, bundle_b);
            let error = setup.refused();
            assert_eq!(
                error,
                ListenerConfigError::SameCa("ops-a".to_owned(), "ops-b".to_owned()),
                "case {index}"
            );
            let message = error.to_string();
            assert!(
                message.contains("ops-a") && message.contains("ops-b"),
                "{message}"
            );
        }
        // Two references to the same file.
        assert_eq!(
            Setup::full()
                .anchors(&[("ops-a", BUNDLE_A), ("ops-b", BUNDLE_A)])
                .refused(),
            ListenerConfigError::SameCa("ops-a".to_owned(), "ops-b".to_owned())
        );
        for bundle_b in [
            pem("CERTIFICATE", &other_subject),
            pem("CERTIFICATE", &other_key),
        ] {
            let config = Setup::full().file(BUNDLE_B, bundle_b).config();
            assert_eq!(config.trust_anchors().len(), 2);
        }
    }

    /// A CA twice in one bundle, the same DER or re-issued, counts once;
    /// a bundle of two CAs holds both.
    #[test]
    fn a_ca_twice_in_one_bundle_counts_once() {
        let fixture = Fixture::load();
        let client_ca = fixture.certificate("client_ca");
        let mut reissued = der(&client_ca);
        *reissued.last_mut().unwrap() ^= 1;
        let server_ca = fixture.certificate("server_ca");
        for (bundle, anchors) in [
            (client_ca.clone() + &client_ca, 1),
            (client_ca.clone() + &pem("CERTIFICATE", &reissued), 1),
            (client_ca.clone() + &server_ca + &client_ca, 2),
        ] {
            let config = Setup::full().file(BUNDLE_A, bundle).config();
            assert_eq!(config.trust_anchors()[0].reference(), "ops-a");
            assert_eq!(config.trust_anchors()[0].roots().len(), anchors);
        }
    }

    /// A DER element: its tag and contents.
    fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if contents.len() < 0x80 {
            out.push(u8::try_from(contents.len()).unwrap());
        } else {
            let octets: Vec<u8> = contents
                .len()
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

    /// The DER elements of `input`, each as its tag and contents.
    fn elements(mut input: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        while !input.is_empty() {
            let (length, header) = match input[1] {
                short @ 0..=0x7f => (usize::from(short), 2),
                long => {
                    let count = usize::from(long & 0x7f);
                    let length = input[2..2 + count]
                        .iter()
                        .fold(0, |length, octet| length * 256 + usize::from(*octet));
                    (length, 2 + count)
                }
            };
            out.push((input[0], input[header..header + length].to_vec()));
            input = &input[header + length..];
        }
        out
    }

    fn encode(elements: &[(u8, Vec<u8>)]) -> Vec<u8> {
        elements
            .iter()
            .flat_map(|(tag, contents)| tlv(*tag, contents))
            .collect()
    }

    /// The certificate `der` with a critical nameConstraints extension
    /// (2.5.29.30) appended, permitting the DNS subtree `dns`: the same
    /// subject and public key, other name constraints (the signature is not
    /// checked on a trust anchor).
    fn with_name_constraints(der: &[u8], dns: &str) -> Vec<u8> {
        let outer = elements(der);
        assert_eq!(outer.len(), 1);
        let mut parts = elements(&outer[0].1);
        let mut tbs = elements(&parts[0].1);
        let subtree = tlv(0x30, &tlv(0x82, dns.as_bytes()));
        let value = tlv(0x30, &tlv(0xa0, &subtree));
        let extension = tlv(
            0x30,
            &[
                tlv(0x06, &[0x55, 0x1d, 0x1e]),
                tlv(0x01, &[0xff]),
                tlv(0x04, &value),
            ]
            .concat(),
        );
        match tbs.last_mut() {
            Some((0xa3, extensions)) => {
                let mut list = elements(extensions);
                assert_eq!(list.len(), 1);
                list[0].1.extend(extension);
                *extensions = encode(&list);
            }
            _ => tbs.push((0xa3, tlv(0x30, &extension))),
        }
        parts[0].1 = encode(&tbs);
        tlv(0x30, &encode(&parts))
    }

    /// Within one bundle the whole trust anchor is compared: the same
    /// anchor with the same name constraints counts once, in either order,
    /// and keeps its constraints; the same CA (subject and public key) with
    /// other name constraints, or with and without, is refused in either
    /// order, naming the reference and no constraint. Across references
    /// the CA alone is compared (Q14).
    #[test]
    fn name_constraints_are_part_of_the_trust_anchor() {
        let fixture = Fixture::load();
        let plain_der = der(&fixture.certificate("client_ca"));
        let ca = anchor(&plain_der);
        let a_der = with_name_constraints(&plain_der, "a-constraint.example");
        let b_der = with_name_constraints(&plain_der, "b-constraint.example");
        for constrained in [&a_der, &b_der] {
            let constrained = anchor(constrained);
            assert_eq!(constrained.subject, ca.subject);
            assert_eq!(
                constrained.subject_public_key_info,
                ca.subject_public_key_info
            );
            assert!(constrained.name_constraints.is_some());
        }
        assert_ne!(
            anchor(&a_der).name_constraints,
            anchor(&b_der).name_constraints
        );
        assert!(ca.name_constraints.is_none());
        let [plain, a, b] = [&plain_der, &a_der, &b_der].map(|der| pem("CERTIFICATE", der));

        let reissued_a = {
            let mut der = a_der.clone();
            *der.last_mut().unwrap() ^= 1;
            pem("CERTIFICATE", &der)
        };
        for bundle in [
            a.clone() + &a,
            a.clone() + &reissued_a,
            reissued_a.clone() + &a,
        ] {
            let config = Setup::full().file(BUNDLE_A, bundle).config();
            let roots = &config.trust_anchors()[0].roots().roots;
            assert_eq!(roots.len(), 1);
            assert_eq!(roots[0], anchor(&a_der));
        }
        for bundle in [
            plain.clone() + &plain,
            plain.clone() + &pem("CERTIFICATE", &plain_der),
        ] {
            let config = Setup::full().file(BUNDLE_A, bundle).config();
            assert_eq!(
                config.trust_anchors()[0].roots().roots,
                std::slice::from_ref(&ca)
            );
        }
        for (index, bundle) in [
            plain.clone() + &a,
            a.clone() + &plain,
            a.clone() + &b,
            b.clone() + &a,
            a.clone() + &fixture.certificate("server_ca") + &b,
        ]
        .into_iter()
        .enumerate()
        {
            let error = Setup::full().file(BUNDLE_A, bundle).refused();
            assert_eq!(
                error,
                ListenerConfigError::ConflictingNameConstraints("ops-a".to_owned()),
                "case {index}"
            );
            let message = error.to_string();
            assert!(message.contains("ops-a"), "{message}");
            assert!(!message.contains("constraint.example"), "{message}");
        }
        // Across references: the same CA whatever its constraints.
        for (bundle_a, bundle_b) in [(&plain, &a), (&a, &plain), (&a, &b), (&a, &a)] {
            assert_eq!(
                Setup::full()
                    .file(BUNDLE_A, bundle_a.clone())
                    .file(BUNDLE_B, bundle_b.clone())
                    .refused(),
                ListenerConfigError::SameCa("ops-a".to_owned(), "ops-b".to_owned())
            );
        }
    }

    /// The shared PEM decoder's rules, through the listener's files: the
    /// 1 MiB bound (a file of exactly 1 MiB is read), a section left open
    /// after a good certificate, bad base64, and a key file with an `EC
    /// PARAMETERS` section before its key.
    #[test]
    fn the_shared_pem_rules_hold() {
        let fixture = Fixture::load();
        let cert = fixture.certificate("server_localhost");
        let limit = usize::try_from(MAX_FILE_SIZE).unwrap();
        let padded = |size: usize| {
            let mut bytes = cert.clone().into_bytes();
            bytes.resize(size, b'\n');
            bytes
        };
        let config = Setup::full().file(CERT_FILE, padded(limit)).config();
        assert_eq!(config.server_chain().len(), 1);
        let bundle = |size: usize| {
            let mut bytes = fixture.certificate("client_ca").into_bytes();
            bytes.resize(size, b'\n');
            bytes
        };
        let config = Setup::full().file(BUNDLE_A, bundle(limit)).config();
        assert_eq!(config.trust_anchors()[0].roots().len(), 1);
        assert_eq!(
            Setup::full().file(CERT_FILE, padded(limit + 1)).refused(),
            ListenerConfigError::File(TLS_CERT_FILE_VAR, FileProblem::TooLarge)
        );
        assert_eq!(
            Setup::full().file(BUNDLE_A, bundle(limit + 1)).refused(),
            ListenerConfigError::Bundle("ops-a".to_owned(), FileProblem::TooLarge)
        );
        let unterminated = format!("{cert}-----BEGIN CERTIFICATE-----\nAAAA\n");
        let bad_base64 =
            format!("{cert}-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n");
        for text in [unterminated, bad_base64] {
            assert_eq!(
                Setup::full().file(CERT_FILE, text.clone()).refused(),
                ListenerConfigError::File(TLS_CERT_FILE_VAR, FileProblem::InvalidPem)
            );
            assert_eq!(
                Setup::full().file(BUNDLE_A, text).refused(),
                ListenerConfigError::Bundle("ops-a".to_owned(), FileProblem::InvalidPem)
            );
        }
        let sec1 = fixture.private_key("client_p256_sec1");
        assert_eq!(
            Setup::full()
                .file(KEY_FILE, sec1.clone())
                .config()
                .server_key_kind(),
            ServerKeyKind::EcdsaP256
        );
        let parameters =
            "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n";
        for text in [format!("{parameters}{sec1}"), format!("{sec1}{parameters}")] {
            assert_eq!(
                Setup::full().file(KEY_FILE, text).refused(),
                ListenerConfigError::File(TLS_KEY_FILE_VAR, FileProblem::InvalidPem)
            );
        }
    }

    /// The production reader and resolver: real files in a fresh
    /// directory, and an address literal.
    #[test]
    fn the_files_are_read_from_the_file_system() {
        let fixture = Fixture::load();
        let directory = std::env::temp_dir().join(format!(
            "skyoauth-admin-listener-config-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let write = |name: &str, text: &str| {
            let file = directory.join(name);
            std::fs::write(&file, text).unwrap();
            file.into_os_string()
        };
        let cert = write("cert.pem", &fixture.certificate("server_localhost_ed25519"));
        let key = write("key.pem", &fixture.private_key("server_localhost_ed25519"));
        let bundle = write("bundle.pem", &fixture.certificate("client_ca"));
        let anchors = write(
            "anchors.json",
            &serde_json::json!({ "ops-a": bundle.to_str().unwrap() }).to_string(),
        );
        let vars = [
            (ADDR_VAR, OsString::from("127.0.0.1:9443")),
            (TLS_CERT_FILE_VAR, cert),
            (TLS_KEY_FILE_VAR, key),
            (TRUST_ANCHORS_FILE_VAR, anchors),
            (MAX_CONNECTIONS_VAR, OsString::from("8")),
        ];
        let lookup = |var: &str| {
            vars.iter()
                .find(|(name, _)| *name == var)
                .map(|(_, value)| value.clone())
        };
        let config = AdminListenerConfig::from_lookup(lookup).unwrap().unwrap();
        assert_eq!(
            config.addrs(),
            ["127.0.0.1:9443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(config.server_key_kind(), ServerKeyKind::Ed25519);
        assert_eq!(config.trust_anchors().len(), 1);
        assert_eq!(
            config.limits(),
            ServeLimits::default().with_max_connections(8).unwrap()
        );
        // The production resolver's addresses go through the overlap check
        // (a non-zero port, so the check is not skipped).
        config
            .check_http_listener(&["127.0.0.1:8080".parse().unwrap()])
            .unwrap();
        assert_eq!(
            config
                .check_http_listener(&["127.0.0.1:9443".parse().unwrap()])
                .unwrap_err(),
            ListenerConfigError::HttpListenerAddress
        );
        // A value the system resolver does not take.
        let unresolvable = |var: &str| match var {
            ADDR_VAR => Some(OsString::from("127.0.0.1")),
            _ => lookup(var),
        };
        assert_eq!(
            AdminListenerConfig::from_lookup(unresolvable).unwrap_err(),
            ListenerConfigError::UnresolvableAddress
        );
        // A directory is not a regular file.
        let directory_vars = [
            (ADDR_VAR, OsString::from("127.0.0.1:0")),
            (TLS_CERT_FILE_VAR, directory.clone().into_os_string()),
            (TLS_KEY_FILE_VAR, OsString::from("unused")),
            (TRUST_ANCHORS_FILE_VAR, OsString::from("unused")),
        ];
        let error = AdminListenerConfig::from_lookup(|var: &str| {
            directory_vars
                .iter()
                .find(|(name, _)| *name == var)
                .map(|(_, value)| value.clone())
        })
        .unwrap_err();
        assert_eq!(
            error,
            ListenerConfigError::File(TLS_CERT_FILE_VAR, FileProblem::Unreadable)
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
