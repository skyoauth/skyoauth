//! The audit sink's deployment configuration and its digest.

use std::{
    ffi::{OsStr, OsString},
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    sync::Arc,
};

use sha2::{Digest as _, Sha256};
use tokio_rustls::rustls::{
    self, ClientConfig, RootCertStore,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{
        CertificateDer, DnsName, PrivateKeyDer, ServerName,
        pem::{PemObject, SectionKind},
    },
    server::ParsedCertificate,
};

use crate::config_file::{MAX_FILE_SIZE, read_regular_file};
use crate::persistence::registry::push_string;

/// Environment variable holding the sink's endpoint, `host:port`: a DNS
/// name, an IPv4 literal or a bracketed IPv6 literal (`[::1]:6514`), and a
/// port from 1 to 65535.
pub const ENDPOINT_VAR: &str = "SKYOAUTH_AUDIT_SINK_ENDPOINT";
/// Environment variable holding the path of a PEM file with the CA
/// certificates that sign the sink's certificate: the only trust anchors.
pub const CA_FILE_VAR: &str = "SKYOAUTH_AUDIT_SINK_CA_FILE";
/// Environment variable holding the name the sink's certificate must
/// carry: a DNS name or an IP literal. Defaults to the endpoint's host (an
/// IP literal then needs an IP subjectAltName).
pub const SERVER_NAME_VAR: &str = "SKYOAUTH_AUDIT_SINK_SERVER_NAME";
/// Environment variable holding the path of a PEM file with the client
/// certificate chain, leaf first, for mutual TLS. Set with
/// [`CLIENT_KEY_FILE_VAR`] or not at all.
pub const CLIENT_CERT_FILE_VAR: &str = "SKYOAUTH_AUDIT_SINK_CLIENT_CERT_FILE";
/// Environment variable holding the path of a PEM file with the client
/// certificate's private key, for mutual TLS. Set with
/// [`CLIENT_CERT_FILE_VAR`] or not at all.
pub const CLIENT_KEY_FILE_VAR: &str = "SKYOAUTH_AUDIT_SINK_CLIENT_KEY_FILE";

/// [`ENDPOINT_VAR`] of the previous sink, which the handover drains (D6d).
pub const PREVIOUS_ENDPOINT_VAR: &str = "SKYOAUTH_AUDIT_SINK_PREVIOUS_ENDPOINT";
/// [`CA_FILE_VAR`] of the previous sink.
pub const PREVIOUS_CA_FILE_VAR: &str = "SKYOAUTH_AUDIT_SINK_PREVIOUS_CA_FILE";
/// [`SERVER_NAME_VAR`] of the previous sink.
pub const PREVIOUS_SERVER_NAME_VAR: &str = "SKYOAUTH_AUDIT_SINK_PREVIOUS_SERVER_NAME";
/// [`CLIENT_CERT_FILE_VAR`] of the previous sink.
pub const PREVIOUS_CLIENT_CERT_FILE_VAR: &str = "SKYOAUTH_AUDIT_SINK_PREVIOUS_CLIENT_CERT_FILE";
/// [`CLIENT_KEY_FILE_VAR`] of the previous sink.
pub const PREVIOUS_CLIENT_KEY_FILE_VAR: &str = "SKYOAUTH_AUDIT_SINK_PREVIOUS_CLIENT_KEY_FILE";

/// Each variable of the sink and its previous sink's counterpart.
const PREVIOUS_VARS: [(&str, &str); 5] = [
    (ENDPOINT_VAR, PREVIOUS_ENDPOINT_VAR),
    (CA_FILE_VAR, PREVIOUS_CA_FILE_VAR),
    (SERVER_NAME_VAR, PREVIOUS_SERVER_NAME_VAR),
    (CLIENT_CERT_FILE_VAR, PREVIOUS_CLIENT_CERT_FILE_VAR),
    (CLIENT_KEY_FILE_VAR, PREVIOUS_CLIENT_KEY_FILE_VAR),
];

/// The previous sink's counterpart of the sink variable `var`.
fn previous_var(var: &str) -> Option<&'static str> {
    PREVIOUS_VARS
        .iter()
        .find(|(current, _)| *current == var)
        .map(|(_, previous)| *previous)
}

/// A partial or invalid configuration of the previous sink
/// (`SKYOAUTH_AUDIT_SINK_PREVIOUS_*`): the [`SinkConfigError`] the same
/// variables of the sink would give, naming the previous sink's variable,
/// never its value. It never stops the service or the handover: the
/// previous sink is then not drained (D6d).
#[derive(Clone, PartialEq, Eq)]
pub struct PreviousConfigError(SinkConfigError);

impl PreviousConfigError {
    /// The previous sink's variable the error is about, for an alert's
    /// `variable` field: the name, never its value.
    pub fn variable(&self) -> &'static str {
        let var = self.0.variable();
        previous_var(var).unwrap_or(var)
    }
}

impl fmt::Display for PreviousConfigError {
    /// The sink's message, every variable named as the previous sink's.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            &self
                .0
                .to_string()
                .replace("SKYOAUTH_AUDIT_SINK_", "SKYOAUTH_AUDIT_SINK_PREVIOUS_"),
        )
    }
}

impl fmt::Debug for PreviousConfigError {
    /// The variable only, as the previous sink's.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PreviousConfigError")
            .field(&self.variable())
            .finish()
    }
}

impl std::error::Error for PreviousConfigError {}

/// The domain separator of [`SinkConfig::digest`], followed by one 0x00
/// byte.
const DIGEST_DOMAIN: &[u8] = b"skyoauth.audit-sink.v1";

/// The domain separator of [`SinkConfig::identity`].
const IDENTITY_DOMAIN: &[u8] = b"skyoauth.audit-sink.identity.v1";

/// The labels a certificate file's PEM sections may carry.
const CERTIFICATE_LABELS: &[&str] = &["CERTIFICATE"];
/// The labels the key file's one PEM section may carry: PKCS#8, SEC 1 and
/// PKCS#1.
const KEY_LABELS: &[&str] = &["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"];

/// A host or server name, in the form the digest writes it. No `Debug`:
/// it would print the name.
#[derive(Clone, PartialEq, Eq)]
pub(super) enum Name {
    /// A DNS name, lower-cased, with no trailing dot.
    Dns(String),
    /// An IP literal.
    Ip(IpAddr),
}

impl Name {
    /// The name as the certificate check takes it.
    fn server_name(&self) -> ServerName<'static> {
        match self {
            // `parse_name` validated it.
            Self::Dns(name) => ServerName::DnsName(
                DnsName::try_from(name.as_str())
                    .expect("a validated DNS name")
                    .to_owned(),
            ),
            Self::Ip(ip) => ServerName::IpAddress((*ip).into()),
        }
    }

    /// The canonical text: the lower-cased DNS name, or the IP literal in
    /// Rust's canonical form (RFC 5952 for IPv6), without brackets.
    fn text(&self) -> String {
        match self {
            Self::Dns(name) => name.clone(),
            Self::Ip(ip) => ip.to_string(),
        }
    }
}

/// The audit sink's validated deployment configuration.
///
/// Read by [`SinkConfig::from_lookup`] (or [`SinkConfig::from_env`]), which
/// reads the CA file and the optional client certificate and key files once
/// and builds the TLS client configuration: the CA file's certificates are
/// the only trust anchors, with `rustls`'s default protocol versions (TLS
/// 1.2 and 1.3) and the `aws-lc-rs` provider, which offers the hybrid
/// post-quantum key exchange X25519MLKEM768 first (`tls_provider`).
///
/// `Debug` shows the number of CA certificates and whether a client
/// certificate is configured, never the endpoint, a name, a path or key
/// material. The private key is held only inside the TLS client
/// configuration; its buffer is not wiped (that would need `zeroize` as a
/// direct dependency; a residual for M1a).
pub struct SinkConfig {
    host: Name,
    port: u16,
    server_name: Name,
    /// The CA certificates, as the sorted, de-duplicated lowercase hex
    /// SHA-256 of each certificate's DER.
    ca_sha256: Vec<String>,
    /// The client certificate chain, as the lowercase hex SHA-256 of each
    /// certificate's DER in file order, when mutual TLS is configured.
    client_cert_sha256: Option<Vec<String>>,
    client_config: Arc<ClientConfig>,
}

/// An audit sink configuration error. Messages name the variable, never
/// its value or anything read from a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SinkConfigError {
    /// The named variable is unset or empty while another audit sink
    /// variable is set: a partial configuration. The endpoint and the CA
    /// file go together, the server name and the client files need the
    /// endpoint, and the client certificate and key files go together.
    Missing(&'static str),
    /// [`ENDPOINT_VAR`] is not `host:port` with a DNS name, an IPv4 literal
    /// or a bracketed IPv6 literal and a port from 1 to 65535, or its host
    /// is an unspecified address (`0.0.0.0`, `[::]`, `[::ffff:0.0.0.0]`), or
    /// is not Unicode.
    InvalidEndpoint,
    /// [`SERVER_NAME_VAR`] is not a DNS name or an IP literal, or is not
    /// Unicode.
    InvalidServerName,
    /// The file the named variable points to cannot be read, or is not a
    /// regular file (a FIFO, a device or a directory).
    Unreadable(&'static str),
    /// The file the named variable points to is empty.
    EmptyFile(&'static str),
    /// The file the named variable points to is larger than 1 MiB.
    TooLarge(&'static str),
    /// The file the named variable points to is not valid PEM, or holds a
    /// section of the wrong kind: every line holding `-----BEGIN` of a
    /// certificate file must start a `CERTIFICATE` section, and the key
    /// file must hold exactly one section, a `PRIVATE KEY` (PKCS#8), `EC
    /// PRIVATE KEY` (SEC 1) or `RSA PRIVATE KEY` (PKCS#1) one. Any other
    /// label is refused, among them `ENCRYPTED PRIVATE KEY` and `TRUSTED
    /// CERTIFICATE`.
    InvalidPem(&'static str),
    /// The certificate file the named variable points to holds no
    /// certificate.
    NoCertificate(&'static str),
    /// A certificate in the file the named variable points to cannot be
    /// parsed: for the client certificate file, any certificate of the
    /// chain, not only the leaf.
    InvalidCertificate(&'static str),
    /// The private key in [`CLIENT_KEY_FILE_VAR`]'s file is of an
    /// unsupported kind or cannot be parsed.
    InvalidClientKey,
    /// The private key in [`CLIENT_KEY_FILE_VAR`]'s file does not match the
    /// first certificate of [`CLIENT_CERT_FILE_VAR`]'s file.
    ClientKeyMismatch,
}

impl fmt::Display for SinkConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(var) => write!(
                f,
                "{var} is not set, but other audit sink variables are; the endpoint \
                 and the CA file go together, the server name and the client files \
                 need the endpoint, and the client certificate and key files go \
                 together"
            ),
            Self::InvalidEndpoint => write!(
                f,
                "{ENDPOINT_VAR} must be host:port, with a DNS name, an IPv4 address \
                 or a bracketed IPv6 address ([::1]:6514) that is not an unspecified \
                 address, and a port from 1 to 65535"
            ),
            Self::InvalidServerName => {
                write!(f, "{SERVER_NAME_VAR} must be a DNS name or an IP address")
            }
            Self::Unreadable(var) => write!(
                f,
                "the file named by {var} cannot be read or is not a regular file"
            ),
            Self::EmptyFile(var) => write!(f, "the file named by {var} is empty"),
            Self::TooLarge(var) => write!(f, "the file named by {var} is larger than 1 MiB"),
            Self::InvalidPem(var) => write!(
                f,
                "the file named by {var} is not valid PEM or holds a section of the \
                 wrong kind (certificate files hold only CERTIFICATE sections, the \
                 key file exactly one PRIVATE KEY, EC PRIVATE KEY or RSA PRIVATE KEY \
                 section)"
            ),
            Self::NoCertificate(var) => {
                write!(f, "the file named by {var} holds no certificate")
            }
            Self::InvalidCertificate(var) => write!(
                f,
                "the file named by {var} holds a certificate that cannot be parsed"
            ),
            Self::InvalidClientKey => write!(
                f,
                "the file named by {CLIENT_KEY_FILE_VAR} holds a private key of an \
                 unsupported kind or one that cannot be parsed"
            ),
            Self::ClientKeyMismatch => write!(
                f,
                "the private key named by {CLIENT_KEY_FILE_VAR} does not match the \
                 first certificate named by {CLIENT_CERT_FILE_VAR}"
            ),
        }
    }
}

impl std::error::Error for SinkConfigError {}

impl SinkConfigError {
    /// The variable the error is about, for an alert's `variable` field:
    /// the name, never its value. A client key that cannot be parsed or
    /// does not match the client certificate names [`CLIENT_KEY_FILE_VAR`].
    pub fn variable(&self) -> &'static str {
        match self {
            Self::Missing(var)
            | Self::Unreadable(var)
            | Self::EmptyFile(var)
            | Self::TooLarge(var)
            | Self::InvalidPem(var)
            | Self::NoCertificate(var)
            | Self::InvalidCertificate(var) => var,
            Self::InvalidEndpoint => ENDPOINT_VAR,
            Self::InvalidServerName => SERVER_NAME_VAR,
            Self::InvalidClientKey | Self::ClientKeyMismatch => CLIENT_KEY_FILE_VAR,
        }
    }
}

impl SinkConfig {
    /// Reads the configuration from the process environment and the files
    /// it names. `Ok(None)` means no sink is configured.
    pub fn from_env() -> Result<Option<Self>, SinkConfigError> {
        Self::from_lookup(|var| std::env::var_os(var))
    }

    /// Reads the configuration through `lookup`, which maps a variable name
    /// to its value; an empty value counts as unset. A value need not be
    /// Unicode to count as set: the file variables are native paths, and an
    /// endpoint or server name that is not Unicode is invalid (never taken
    /// as unset). The files it names are read from the file system, once
    /// each.
    ///
    /// `Ok(None)` means no audit sink variable is set: no sink is
    /// configured, which is not an error here. A partial configuration is
    /// an error ([`SinkConfigError::Missing`]), and so is an unreadable,
    /// empty, unparsable or not regular file, or one larger than 1 MiB.
    /// There is no plaintext fallback.
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Option<Self>, SinkConfigError> {
        Self::from_lookup_with_files(lookup, read_regular_file)
    }

    /// The previous sink's configuration, from the process environment:
    /// [`SinkConfig::previous_from_lookup`].
    pub fn previous_from_env() -> Result<Option<Self>, PreviousConfigError> {
        Self::previous_from_lookup(|var| std::env::var_os(var))
    }

    /// The previous sink's configuration (D6d), read through `lookup` from
    /// `SKYOAUTH_AUDIT_SINK_PREVIOUS_*`, the same five variables with that
    /// prefix, by the same rules as [`SinkConfig::from_lookup`]: `Ok(None)`
    /// when none is set, an error naming the previous sink's variable for
    /// a partial or invalid one.
    pub fn previous_from_lookup(
        lookup: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Option<Self>, PreviousConfigError> {
        Self::previous_from_lookup_with_files(lookup, read_regular_file)
    }

    /// [`SinkConfig::previous_from_lookup`] with the file reader passed in.
    pub(super) fn previous_from_lookup_with_files(
        lookup: impl Fn(&str) -> Option<OsString>,
        read: impl Fn(&Path) -> Option<Vec<u8>>,
    ) -> Result<Option<Self>, PreviousConfigError> {
        Self::from_lookup_with_files(|var| previous_var(var).and_then(&lookup), read)
            .map_err(PreviousConfigError)
    }

    /// [`SinkConfig::from_lookup`] with the file reader passed in; `None`
    /// from `read` means the file cannot be read. A reader returns at most
    /// one byte more than [`MAX_FILE_SIZE`]; more is refused as too large.
    pub(super) fn from_lookup_with_files(
        lookup: impl Fn(&str) -> Option<OsString>,
        read: impl Fn(&Path) -> Option<Vec<u8>>,
    ) -> Result<Option<Self>, SinkConfigError> {
        // A value that is not Unicode is set: an invalid endpoint or server
        // name, or a native file path.
        let get = |var| lookup(var).filter(|value: &OsString| !value.is_empty());
        let endpoint = get(ENDPOINT_VAR);
        let ca_file = get(CA_FILE_VAR);
        let server_name = get(SERVER_NAME_VAR);
        let client_cert_file = get(CLIENT_CERT_FILE_VAR);
        let client_key_file = get(CLIENT_KEY_FILE_VAR);

        let Some(endpoint) = endpoint else {
            return match ca_file.is_some()
                || server_name.is_some()
                || client_cert_file.is_some()
                || client_key_file.is_some()
            {
                true => Err(SinkConfigError::Missing(ENDPOINT_VAR)),
                false => Ok(None),
            };
        };
        let ca_file = ca_file.ok_or(SinkConfigError::Missing(CA_FILE_VAR))?;
        let client_files = match (client_cert_file, client_key_file) {
            (Some(cert), Some(key)) => Some((cert, key)),
            (None, None) => None,
            (Some(_), None) => return Err(SinkConfigError::Missing(CLIENT_KEY_FILE_VAR)),
            (None, Some(_)) => return Err(SinkConfigError::Missing(CLIENT_CERT_FILE_VAR)),
        };

        let (host, port) = endpoint
            .to_str()
            .and_then(parse_endpoint)
            .ok_or(SinkConfigError::InvalidEndpoint)?;
        let server_name = match server_name {
            Some(name) => name
                .to_str()
                .and_then(parse_name)
                .ok_or(SinkConfigError::InvalidServerName)?,
            None => host.clone(),
        };

        let read_file = |var: &'static str, path: &OsStr| {
            let bytes = read(Path::new(path)).ok_or(SinkConfigError::Unreadable(var))?;
            if bytes.len() as u64 > MAX_FILE_SIZE {
                return Err(SinkConfigError::TooLarge(var));
            }
            match bytes.is_empty() {
                true => Err(SinkConfigError::EmptyFile(var)),
                false => Ok(bytes),
            }
        };

        let ca_certificates = certificates(CA_FILE_VAR, &read_file(CA_FILE_VAR, &ca_file)?)?;
        let mut roots = RootCertStore::empty();
        for certificate in &ca_certificates {
            roots
                .add(certificate.clone())
                .map_err(|_| SinkConfigError::InvalidCertificate(CA_FILE_VAR))?;
        }
        let mut ca_sha256: Vec<String> = ca_certificates.iter().map(|c| sha256_hex(c)).collect();
        ca_sha256.sort();
        ca_sha256.dedup();

        let builder = ClientConfig::builder_with_provider(Arc::new(tls_provider()))
            .with_safe_default_protocol_versions()
            .expect("the aws-lc-rs provider supports the default protocol versions")
            .with_root_certificates(roots);

        let (client_config, client_cert_sha256) = match client_files {
            None => (builder.with_no_client_auth(), None),
            Some((cert_file, key_file)) => {
                let chain = certificates(
                    CLIENT_CERT_FILE_VAR,
                    &read_file(CLIENT_CERT_FILE_VAR, &cert_file)?,
                )?;
                // The TLS configuration checks only the leaf against the
                // key: parse every certificate of the chain, as webpki
                // parses a certificate of a path, before it is hashed.
                for certificate in &chain {
                    ParsedCertificate::try_from(certificate)
                        .map_err(|_| SinkConfigError::InvalidCertificate(CLIENT_CERT_FILE_VAR))?;
                }
                let key = private_key(&read_file(CLIENT_KEY_FILE_VAR, &key_file)?)?;
                let hashes = chain.iter().map(|c| sha256_hex(c)).collect();
                let config =
                    builder
                        .with_client_auth_cert(chain, key)
                        .map_err(|error| match error {
                            rustls::Error::InconsistentKeys(_) => {
                                SinkConfigError::ClientKeyMismatch
                            }
                            rustls::Error::InvalidCertificate(_) => {
                                SinkConfigError::InvalidCertificate(CLIENT_CERT_FILE_VAR)
                            }
                            _ => SinkConfigError::InvalidClientKey,
                        })?;
                (config, Some(hashes))
            }
        };

        Ok(Some(Self {
            host,
            port,
            server_name,
            ca_sha256,
            client_cert_sha256,
            client_config: Arc::new(client_config),
        }))
    }

    /// The configuration digest: SHA-256 over `skyoauth.audit-sink.v1`, one
    /// 0x00 byte and the RFC 8785 (JCS) JSON of `{endpoint, server_name,
    /// ca_sha256, client_cert_sha256}`, where
    ///
    /// - `endpoint` is `host:port`, the host lower-cased and an IPv6
    ///   literal in canonical text, in brackets;
    /// - `server_name` is the effective server name (the endpoint's host
    ///   when [`SERVER_NAME_VAR`] is unset), an IP literal without brackets;
    /// - `ca_sha256` is the sorted, de-duplicated lowercase hex SHA-256 of
    ///   each CA certificate's DER;
    /// - `client_cert_sha256` is the lowercase hex SHA-256 of each
    ///   certificate of the client chain in file order, or `null`.
    ///
    /// Pure: no network. The file paths and the private key are not in it;
    /// a rotated CA or client certificate changes it.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(DIGEST_DOMAIN);
        hasher.update([0]);
        hasher.update(self.canonical_json().as_bytes());
        hasher.finalize().into()
    }

    /// The sink identity: SHA-256 over `skyoauth.audit-sink.identity.v1`,
    /// one 0x00 byte and the JCS JSON of `{endpoint, server_name}`, as
    /// [`digest`](Self::digest) writes the two. No TLS material: a renewed
    /// CA or client certificate keeps it (IR-053).
    pub fn identity(&self) -> [u8; 32] {
        let mut out = String::from("{\"endpoint\":");
        push_string(&mut out, &self.endpoint_text());
        out.push_str(",\"server_name\":");
        push_string(&mut out, &self.server_name.text());
        out.push('}');
        let mut hasher = Sha256::new();
        hasher.update(IDENTITY_DOMAIN);
        hasher.update([0]);
        hasher.update(out.as_bytes());
        hasher.finalize().into()
    }

    /// The JCS JSON the digest covers. The member names are ASCII, so their
    /// fixed order is JCS's sort order.
    fn canonical_json(&self) -> String {
        let push_list = |out: &mut String, list: &[String]| {
            out.push('[');
            for (index, item) in list.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                push_string(out, item);
            }
            out.push(']');
        };
        let mut out = String::from("{\"ca_sha256\":");
        push_list(&mut out, &self.ca_sha256);
        out.push_str(",\"client_cert_sha256\":");
        match &self.client_cert_sha256 {
            Some(list) => push_list(&mut out, list),
            None => out.push_str("null"),
        }
        out.push_str(",\"endpoint\":");
        push_string(&mut out, &self.endpoint_text());
        out.push_str(",\"server_name\":");
        push_string(&mut out, &self.server_name.text());
        out.push('}');
        out
    }

    /// `host:port`, an IPv6 host in brackets.
    fn endpoint_text(&self) -> String {
        match &self.host {
            Name::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", self.port),
            host => format!("{}:{}", host.text(), self.port),
        }
    }

    /// The endpoint's host: a DNS name to resolve, or an IP literal.
    pub(super) fn host(&self) -> &Name {
        &self.host
    }

    pub(super) fn port(&self) -> u16 {
        self.port
    }

    /// The name the sink's certificate must carry.
    pub(super) fn server_name(&self) -> ServerName<'static> {
        self.server_name.server_name()
    }

    pub(super) fn client_config(&self) -> &Arc<ClientConfig> {
        &self.client_config
    }
}

impl fmt::Debug for SinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SinkConfig")
            .field("ca_certificates", &self.ca_sha256.len())
            .field("client_auth", &self.client_cert_sha256.is_some())
            .finish_non_exhaustive()
    }
}

/// Parses `host:port`: a DNS name, an IPv4 literal or a bracketed IPv6
/// literal that is not an unspecified address (`0.0.0.0`, `::`, or `::`
/// mapped to IPv4, `::ffff:0.0.0.0`), and a port from 1 to 65535.
fn parse_endpoint(endpoint: &str) -> Option<(Name, u16)> {
    let (host, port) = match endpoint.strip_prefix('[') {
        Some(rest) => {
            let (ip, port) = rest.split_once("]:")?;
            (Name::Ip(IpAddr::V6(ip.parse::<Ipv6Addr>().ok()?)), port)
        }
        None => {
            let (host, port) = endpoint.rsplit_once(':')?;
            if host.contains(':') {
                return None;
            }
            (parse_name(host)?, port)
        }
    };
    if let Name::Ip(ip) = &host
        && ip.to_canonical().is_unspecified()
    {
        return None;
    }
    Some((host, parse_port(port)?))
}

/// A port from 1 to 65535, in decimal digits only.
fn parse_port(port: &str) -> Option<u16> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    port.parse::<u16>().ok().filter(|port| *port != 0)
}

/// Parses a DNS name (lower-cased; no trailing dot) or an IP literal (an
/// IPv6 literal without brackets).
fn parse_name(name: &str) -> Option<Name> {
    if let Ok(ip) = name.parse::<Ipv4Addr>() {
        return Some(Name::Ip(IpAddr::V4(ip)));
    }
    if let Ok(ip) = name.parse::<Ipv6Addr>() {
        return Some(Name::Ip(IpAddr::V6(ip)));
    }
    if name.ends_with('.') {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    DnsName::try_from(lower.as_str()).ok()?;
    Some(Name::Dns(lower))
}

/// Whether every line of `pem` that holds `-----BEGIN` is, but for trailing
/// white space, the start of a section with one of `labels`. Lines end at a
/// line feed or a carriage return, as for the PEM parser. The parser skips
/// a section whose label it does not know (`ENCRYPTED PRIVATE KEY`,
/// `TRUSTED CERTIFICATE`), so this is what refuses one, and a `-----BEGIN`
/// the parser would not see as a section start (after white space) too.
fn only_labels(pem: &[u8], labels: &[&str]) -> bool {
    const BEGIN: &[u8] = b"-----BEGIN";
    pem.split(|byte| matches!(byte, b'\n' | b'\r')).all(|line| {
        !line.windows(BEGIN.len()).any(|window| window == BEGIN)
            || labels
                .iter()
                .any(|label| line.trim_ascii_end() == format!("-----BEGIN {label}-----").as_bytes())
    })
}

/// Why [`pem_certificates`] refused a PEM file; each caller names its own
/// variable or reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PemCertificatesError {
    /// Not valid PEM, or a section that is not `CERTIFICATE`.
    InvalidPem,
    /// No section at all.
    NoCertificate,
}

/// The certificates of a PEM file that holds only `CERTIFICATE` sections,
/// at least one. Shared by the audit sink's CA and client certificate
/// files and by the admin listener's certificate and trust anchor bundle
/// files (`admin_http/config/listener.rs`).
pub(crate) fn pem_certificates(
    pem: &[u8],
) -> Result<Vec<CertificateDer<'static>>, PemCertificatesError> {
    if !only_labels(pem, CERTIFICATE_LABELS) {
        return Err(PemCertificatesError::InvalidPem);
    }
    let mut certificates = Vec::new();
    for section in <(SectionKind, Vec<u8>)>::pem_slice_iter(pem) {
        match section {
            Ok((SectionKind::Certificate, der)) => certificates.push(CertificateDer::from(der)),
            _ => return Err(PemCertificatesError::InvalidPem),
        }
    }
    match certificates.is_empty() {
        true => Err(PemCertificatesError::NoCertificate),
        false => Ok(certificates),
    }
}

/// The private key of a PEM file that holds exactly one section, a
/// PKCS#8, SEC 1 or PKCS#1 private key; `None` for anything else. Shared
/// by the audit sink's client key file and the admin listener's key file.
pub(crate) fn pem_private_key(pem: &[u8]) -> Option<PrivateKeyDer<'static>> {
    if !only_labels(pem, KEY_LABELS) {
        return None;
    }
    let mut sections = <(SectionKind, Vec<u8>)>::pem_slice_iter(pem);
    let (kind, der) = sections.next()?.ok()?;
    if sections.next().is_some() {
        return None;
    }
    PrivateKeyDer::from_pem(kind, der)
}

/// [`pem_certificates`] with the errors naming `var`.
fn certificates(
    var: &'static str,
    pem: &[u8],
) -> Result<Vec<CertificateDer<'static>>, SinkConfigError> {
    pem_certificates(pem).map_err(|error| match error {
        PemCertificatesError::InvalidPem => SinkConfigError::InvalidPem(var),
        PemCertificatesError::NoCertificate => SinkConfigError::NoCertificate(var),
    })
}

/// [`pem_private_key`] with its refusal naming [`CLIENT_KEY_FILE_VAR`].
fn private_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, SinkConfigError> {
    pem_private_key(pem).ok_or(SinkConfigError::InvalidPem(CLIENT_KEY_FILE_VAR))
}

/// The audit sink client's TLS provider: `rustls`'s `aws-lc-rs` provider
/// with its default cipher suites, signature verification and key
/// exchange groups, the hybrid post-quantum group X25519MLKEM768 moved to
/// the front (docs/proposals/aws-lc-rs-migration-plan.md, PR 1). Without
/// `rustls`'s `prefer-post-quantum` feature the provider's own order offers
/// it last; this crate turns that feature on for the database client
/// (`service/Cargo.toml`), but this order is set here and does not depend
/// on it. First, the client sends its key
/// share with one for X25519, so a sink with X25519 but without the hybrid
/// group completes a fresh handshake without a retry when it selects
/// X25519 (a sink that prefers P-256 can still ask for a P-256 share and
/// cost a retry; `rustls` also remembers the group a server negotiated and
/// may reuse it on a reconnect, so a reconnect to another backend under the
/// same name may need one). TLS 1.2 never uses it.
/// Passed to the configuration explicitly: no process-wide default
/// provider is installed.
fn tls_provider() -> CryptoProvider {
    let preferred = aws_lc_rs::kx_group::X25519MLKEM768;
    let mut provider = aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() != preferred.name());
    provider.kx_groups.insert(0, preferred);
    provider
}

/// The lowercase hex SHA-256 of `der`.
fn sha256_hex(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::audit_sink::test_acceptor::Fixture;

    const ENDPOINT: &str = "sink.example:6514";
    const CA_PATH: &str = "/etc/sink/ca-path-marker.pem";
    const CERT_PATH: &str = "/etc/sink/client-cert-path-marker.pem";
    const KEY_PATH: &str = "/etc/sink/client-key-path-marker.pem";

    /// Reads a configuration from `vars`, with the files of `files`; a path
    /// missing from `files` is unreadable.
    fn read(
        vars: &[(&str, &str)],
        files: &HashMap<&str, Vec<u8>>,
    ) -> Result<Option<SinkConfig>, SinkConfigError> {
        SinkConfig::from_lookup_with_files(
            |var| {
                vars.iter()
                    .find(|(name, _)| *name == var)
                    .map(|(_, value)| OsString::from(value))
            },
            |path| files.get(path.to_str().unwrap()).cloned(),
        )
    }

    fn files(fixture: &Fixture) -> HashMap<&'static str, Vec<u8>> {
        HashMap::from([
            (CA_PATH, fixture.certificate("server_ca").into_bytes()),
            (CERT_PATH, fixture.certificate("client_p256").into_bytes()),
            (KEY_PATH, fixture.private_key("client_p256").into_bytes()),
        ])
    }

    /// A configuration with `endpoint` and the server CA.
    fn with_endpoint(endpoint: &str) -> Result<Option<SinkConfig>, SinkConfigError> {
        let fixture = Fixture::load();
        read(
            &[(ENDPOINT_VAR, endpoint), (CA_FILE_VAR, CA_PATH)],
            &files(&fixture),
        )
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn no_variable_or_only_empty_ones_is_no_sink() {
        let none = HashMap::new();
        assert_eq!(read(&[], &none).unwrap().map(|_| ()), None);
        let empty = [
            (ENDPOINT_VAR, ""),
            (CA_FILE_VAR, ""),
            (SERVER_NAME_VAR, ""),
            (CLIENT_CERT_FILE_VAR, ""),
            (CLIENT_KEY_FILE_VAR, ""),
        ];
        assert_eq!(read(&empty, &none).unwrap().map(|_| ()), None);
    }

    #[test]
    fn a_minimal_configuration_is_read() {
        let config = with_endpoint(ENDPOINT).unwrap().unwrap();
        assert_eq!(config.endpoint_text(), ENDPOINT);
        assert_eq!(config.port(), 6514);
        assert!(config.host() == &Name::Dns("sink.example".into()));
        assert!(config.client_cert_sha256.is_none());
    }

    #[test]
    fn the_client_offers_the_hybrid_post_quantum_group_first() {
        use rustls::NamedGroup;
        let config = with_endpoint(ENDPOINT).unwrap().unwrap();
        let groups: Vec<NamedGroup> = config
            .client_config()
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(
            groups,
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
    }

    #[test]
    fn a_partial_configuration_names_the_missing_variable() {
        let fixture = Fixture::load();
        let files = files(&fixture);
        let cases: &[(&[(&str, &str)], &str)] = &[
            (&[(ENDPOINT_VAR, ENDPOINT)], CA_FILE_VAR),
            (&[(CA_FILE_VAR, CA_PATH)], ENDPOINT_VAR),
            (&[(SERVER_NAME_VAR, "sink.example")], ENDPOINT_VAR),
            (&[(CLIENT_CERT_FILE_VAR, CERT_PATH)], ENDPOINT_VAR),
            (&[(CLIENT_KEY_FILE_VAR, KEY_PATH)], ENDPOINT_VAR),
            (
                &[
                    (CA_FILE_VAR, CA_PATH),
                    (CLIENT_CERT_FILE_VAR, CERT_PATH),
                    (CLIENT_KEY_FILE_VAR, KEY_PATH),
                ],
                ENDPOINT_VAR,
            ),
            (&[(ENDPOINT_VAR, ENDPOINT), (CA_FILE_VAR, "")], CA_FILE_VAR),
            (
                &[
                    (ENDPOINT_VAR, ENDPOINT),
                    (CA_FILE_VAR, CA_PATH),
                    (CLIENT_CERT_FILE_VAR, CERT_PATH),
                ],
                CLIENT_KEY_FILE_VAR,
            ),
            (
                &[
                    (ENDPOINT_VAR, ENDPOINT),
                    (CA_FILE_VAR, CA_PATH),
                    (CLIENT_KEY_FILE_VAR, KEY_PATH),
                    (CLIENT_CERT_FILE_VAR, ""),
                ],
                CLIENT_CERT_FILE_VAR,
            ),
        ];
        for (vars, missing) in cases {
            let error = read(vars, &files).unwrap_err();
            assert_eq!(error, SinkConfigError::Missing(missing), "{vars:?}");
            let message = error.to_string();
            assert!(message.starts_with(missing), "{message}");
            for (_, value) in vars.iter() {
                if !value.is_empty() {
                    assert!(!message.contains(value), "{message}");
                }
            }
        }
    }

    #[test]
    fn valid_endpoints_are_read_in_canonical_form() {
        let cases = [
            ("sink.example:6514", "sink.example:6514"),
            ("SINK.Example:6514", "sink.example:6514"),
            ("sink-1.example:1", "sink-1.example:1"),
            ("localhost:65535", "localhost:65535"),
            ("10.0.0.1:6514", "10.0.0.1:6514"),
            ("[::1]:6514", "[::1]:6514"),
            ("[2001:0DB8:0:0::1]:6514", "[2001:db8::1]:6514"),
            ("sink.example:06514", "sink.example:6514"),
        ];
        for (endpoint, canonical) in cases {
            let config = with_endpoint(endpoint).unwrap().unwrap();
            assert_eq!(config.endpoint_text(), canonical, "{endpoint}");
        }
    }

    #[test]
    fn an_invalid_endpoint_is_refused() {
        let cases = [
            "sink.example",
            "sink.example:",
            ":6514",
            "sink.example:0",
            "sink.example:65536",
            "sink.example:+6514",
            "sink.example:-1",
            "sink.example:6514x",
            "sink.example:6 514",
            "::1:6514",
            "::1",
            "[::1]",
            "[::1]6514",
            "[::1]:",
            "[10.0.0.1]:6514",
            "[fe80::1%eth0]:6514",
            "[sink.example]:6514",
            "sink.example.:6514",
            "sink..example:6514",
            "sink example:6514",
            " sink.example:6514",
            "-sink.example:6514",
            "256.0.0.1:6514",
            "10.0.0:6514",
            "sink.example:6514:6514",
            "s\u{e9}nk.example:6514",
            // Unspecified addresses.
            "0.0.0.0:6514",
            "[::]:6514",
            "[0:0:0:0:0:0:0:0]:6514",
            "[::ffff:0.0.0.0]:6514",
        ];
        for endpoint in cases {
            // The variant carries no value, so its message cannot echo one.
            let error = with_endpoint(endpoint).unwrap_err();
            assert_eq!(error, SinkConfigError::InvalidEndpoint, "{endpoint}");
        }
    }

    #[test]
    fn addresses_next_to_the_unspecified_ones_are_read() {
        for endpoint in ["0.0.0.1:6514", "[::2]:6514", "[::ffff:0.0.0.1]:6514"] {
            with_endpoint(endpoint).unwrap().unwrap();
        }
    }

    #[test]
    fn the_server_name_defaults_to_the_endpoint_host() {
        let fixture = Fixture::load();
        let files = files(&fixture);
        let cases = [
            ("SINK.example:6514", None, "sink.example"),
            ("10.0.0.1:6514", None, "10.0.0.1"),
            ("[2001:db8::1]:6514", None, "2001:db8::1"),
            ("10.0.0.1:6514", Some("Sink.Example"), "sink.example"),
            ("sink.example:6514", Some("2001:0db8::1"), "2001:db8::1"),
            ("sink.example:6514", Some("10.0.0.2"), "10.0.0.2"),
        ];
        for (endpoint, server_name, effective) in cases {
            let mut vars = vec![(ENDPOINT_VAR, endpoint), (CA_FILE_VAR, CA_PATH)];
            if let Some(name) = server_name {
                vars.push((SERVER_NAME_VAR, name));
            }
            let config = read(&vars, &files).unwrap().unwrap();
            assert_eq!(config.server_name.text(), effective, "{endpoint}");
            let expected = match effective.parse::<IpAddr>() {
                Ok(ip) => ServerName::IpAddress(ip.into()),
                Err(_) => ServerName::try_from(effective.to_owned()).unwrap(),
            };
            assert_eq!(config.server_name(), expected);
        }
    }

    #[test]
    fn an_invalid_server_name_is_refused_without_echoing_it() {
        let fixture = Fixture::load();
        let files = files(&fixture);
        for name in [
            "sink.example.",
            "sink..example",
            "[::1]",
            "sink.example:6514",
            "sink example",
            "256.0.0.1",
            "s\u{e9}nk.example",
        ] {
            let error = read(
                &[
                    (ENDPOINT_VAR, ENDPOINT),
                    (CA_FILE_VAR, CA_PATH),
                    (SERVER_NAME_VAR, name),
                ],
                &files,
            )
            .unwrap_err();
            assert_eq!(error, SinkConfigError::InvalidServerName, "{name}");
            assert!(!error.to_string().contains(name));
        }
    }

    /// Reads a configuration with mutual TLS whose files are `ca`, `cert`
    /// and `key` (`None`: unreadable).
    fn with_files(
        ca: Option<&[u8]>,
        cert: Option<&[u8]>,
        key: Option<&[u8]>,
    ) -> Result<Option<SinkConfig>, SinkConfigError> {
        let mut files = HashMap::new();
        for (path, content) in [(CA_PATH, ca), (CERT_PATH, cert), (KEY_PATH, key)] {
            if let Some(content) = content {
                files.insert(path, content.to_vec());
            }
        }
        read(
            &[
                (ENDPOINT_VAR, ENDPOINT),
                (CA_FILE_VAR, CA_PATH),
                (CLIENT_CERT_FILE_VAR, CERT_PATH),
                (CLIENT_KEY_FILE_VAR, KEY_PATH),
            ],
            &files,
        )
    }

    #[test]
    fn mutual_tls_reads_the_chain_and_every_supported_key_form() {
        let fixture = Fixture::load();
        let ca = fixture.certificate("server_ca");
        for (cert, key) in [
            ("client_p256", fixture.private_key("client_p256")),
            ("client_p256", fixture.private_key("client_p256_sec1")),
            ("client_ed25519", fixture.private_key("client_ed25519")),
            ("client_p384", fixture.private_key("client_p384")),
            ("client_p521", fixture.private_key("client_p521")),
            ("client_rsa2048", fixture.private_key("client_rsa2048")),
            (
                "client_rsa2048",
                fixture.private_key("client_rsa2048_pkcs1"),
            ),
        ] {
            let chain = fixture.certificate(cert) + &fixture.certificate("client_ca");
            let config = with_files(
                Some(ca.as_bytes()),
                Some(chain.as_bytes()),
                Some(key.as_bytes()),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                config.client_cert_sha256.as_ref().unwrap().len(),
                2,
                "{cert}"
            );
        }
    }

    /// The committed ML-DSA keys are PKCS#8 version 0 in the seed form (the
    /// `[0]` seed of 32 octets, no public key, 54 bytes of DER, RFC 9881):
    /// `aws-lc-rs` loads each into a signing key of the matching scheme and
    /// no other. The sink's own use of such a key is the next test.
    #[test]
    fn an_ml_dsa_seed_form_key_loads_into_a_signing_key_of_its_scheme() {
        use tokio_rustls::rustls::{
            SignatureScheme, crypto::aws_lc_rs::default_provider, pki_types::pem::PemObject,
            sign::CertifiedKey,
        };
        let fixture = Fixture::load();
        for (name, scheme) in [
            ("client_mldsa44", SignatureScheme::ML_DSA_44),
            ("client_mldsa65", SignatureScheme::ML_DSA_65),
            ("client_mldsa87", SignatureScheme::ML_DSA_87),
            ("server_localhost_mldsa65", SignatureScheme::ML_DSA_65),
        ] {
            let pem = fixture.private_key(name);
            let der = pem_private_key(pem.as_bytes()).expect(name);
            assert_eq!(der.secret_der().len(), 54, "{name}: the seed form");
            let key = default_provider()
                .key_provider
                .load_private_key(der)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(key.choose_scheme(&[scheme]).is_some(), "{name}: {scheme:?}");
            // The key belongs to its own certificate (the server key too,
            // which the sink's leaf match does not reach).
            let leaf =
                CertificateDer::from_pem_slice(fixture.certificate(name).as_bytes()).expect(name);
            CertifiedKey::new(vec![leaf], key.clone())
                .keys_match()
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            for other in [
                SignatureScheme::ED25519,
                SignatureScheme::ECDSA_NISTP256_SHA256,
            ] {
                assert!(key.choose_scheme(&[other]).is_none(), "{name}: {other:?}");
            }
        }
    }

    /// Today the audit sink takes an ML-DSA client key (the three client
    /// leaves; `server_localhost_mldsa65` is a server key, issued by
    /// `server_ca`, and is not a client chain): the tasks row "Audit sink:
    /// refuse or pin ML-DSA client keys" decides whether it should. This
    /// pins what is true now: if the sink starts refusing the key, this
    /// fails and the row is the place to decide.
    #[test]
    fn the_sink_takes_an_ml_dsa_client_key_today() {
        let fixture = Fixture::load();
        let ca = fixture.certificate("server_ca");
        for name in ["client_mldsa44", "client_mldsa65", "client_mldsa87"] {
            let chain = fixture.certificate(name) + &fixture.certificate("client_ca");
            let config = with_files(
                Some(ca.as_bytes()),
                Some(chain.as_bytes()),
                Some(fixture.private_key(name).as_bytes()),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                config.client_cert_sha256.as_ref().unwrap().len(),
                2,
                "{name}"
            );
        }
    }

    /// A positive control for the ML-DSA refusals: the committed chain of
    /// `client_ed25519_mldsa_ca` (an Ed25519 leaf signed by the ML-DSA-65
    /// CA `client_ca_mldsa65`) verifies at the fixture clock with the
    /// default provider's verifier, so a refusal elsewhere (the admin
    /// listener's narrowed provider) cannot come from a damaged signature
    /// in the fixture.
    #[test]
    fn the_ml_dsa_ca_signature_verifies_with_the_default_provider() {
        use std::sync::Arc;
        use tokio_rustls::rustls::{
            RootCertStore,
            crypto::aws_lc_rs::default_provider,
            pki_types::{CertificateDer, pem::PemObject},
            server::WebPkiClientVerifier,
        };
        let fixture = Fixture::load();
        let der = |name: &str| {
            CertificateDer::from_pem_slice(fixture.certificate(name).as_bytes()).unwrap()
        };
        let mut roots = RootCertStore::empty();
        roots.add(der("client_ca_mldsa65")).unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(default_provider()),
        )
        .build()
        .unwrap();
        let now = fixture.clock().current_time().expect("the fixture time");
        verifier
            .verify_client_cert(&der("client_ed25519_mldsa_ca"), &[], now)
            .expect("the ML-DSA-65 CA signature verifies");
        // And not under the unrelated CA: the control can fail.
        let mut other = RootCertStore::empty();
        other.add(der("client_ca")).unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(other),
            Arc::new(default_provider()),
        )
        .build()
        .unwrap();
        assert!(
            verifier
                .verify_client_cert(&der("client_ed25519_mldsa_ca"), &[], now)
                .is_err()
        );
    }

    #[test]
    fn unreadable_empty_and_unparsable_files_are_refused() {
        let fixture = Fixture::load();
        let ca = fixture.certificate("server_ca");
        let cert = fixture.certificate("client_p256");
        let key = fixture.private_key("client_p256");
        let (ca, cert, key) = (ca.as_bytes(), cert.as_bytes(), key.as_bytes());
        let bad_base64 = b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        let not_der = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let bad_key = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        let no_end = b"-----BEGIN CERTIFICATE-----\nAAAA\n";
        let text = b"no PEM section here\n";
        let ca_and_key = [ca, key].concat();
        let two_keys = [key, key].concat();
        let key_and_cert = [key, cert].concat();
        let encrypted = fixture.private_key("client_ed25519_encrypted");
        let mismatched = fixture.private_key("client_ed25519_mismatched_key");
        let ed25519_cert = fixture.certificate("client_ed25519_mismatched_key");
        let other_key = fixture.private_key("client_ed25519");
        use SinkConfigError::*;
        type Case<'a> = (
            Option<&'a [u8]>,
            Option<&'a [u8]>,
            Option<&'a [u8]>,
            SinkConfigError,
        );
        let cases: Vec<Case> = vec![
            (None, Some(cert), Some(key), Unreadable(CA_FILE_VAR)),
            (Some(ca), None, Some(key), Unreadable(CLIENT_CERT_FILE_VAR)),
            (Some(ca), Some(cert), None, Unreadable(CLIENT_KEY_FILE_VAR)),
            (Some(b""), Some(cert), Some(key), EmptyFile(CA_FILE_VAR)),
            (
                Some(ca),
                Some(b""),
                Some(key),
                EmptyFile(CLIENT_CERT_FILE_VAR),
            ),
            (
                Some(ca),
                Some(cert),
                Some(b""),
                EmptyFile(CLIENT_KEY_FILE_VAR),
            ),
            (
                Some(bad_base64),
                Some(cert),
                Some(key),
                InvalidPem(CA_FILE_VAR),
            ),
            (Some(no_end), Some(cert), Some(key), InvalidPem(CA_FILE_VAR)),
            (
                Some(&ca_and_key),
                Some(cert),
                Some(key),
                InvalidPem(CA_FILE_VAR),
            ),
            (
                Some(text),
                Some(cert),
                Some(key),
                NoCertificate(CA_FILE_VAR),
            ),
            (
                Some(not_der),
                Some(cert),
                Some(key),
                InvalidCertificate(CA_FILE_VAR),
            ),
            (
                Some(ca),
                Some(text),
                Some(key),
                NoCertificate(CLIENT_CERT_FILE_VAR),
            ),
            (
                Some(ca),
                Some(&key_and_cert),
                Some(key),
                InvalidPem(CLIENT_CERT_FILE_VAR),
            ),
            (
                Some(ca),
                Some(not_der),
                Some(key),
                InvalidCertificate(CLIENT_CERT_FILE_VAR),
            ),
            (
                Some(ca),
                Some(cert),
                Some(text),
                InvalidPem(CLIENT_KEY_FILE_VAR),
            ),
            (
                Some(ca),
                Some(cert),
                Some(bad_base64),
                InvalidPem(CLIENT_KEY_FILE_VAR),
            ),
            (
                Some(ca),
                Some(cert),
                Some(cert),
                InvalidPem(CLIENT_KEY_FILE_VAR),
            ),
            (
                Some(ca),
                Some(cert),
                Some(&two_keys),
                InvalidPem(CLIENT_KEY_FILE_VAR),
            ),
            (
                Some(ca),
                Some(cert),
                Some(&key_and_cert),
                InvalidPem(CLIENT_KEY_FILE_VAR),
            ),
            (
                Some(ca),
                Some(cert),
                Some(encrypted.as_bytes()),
                InvalidPem(CLIENT_KEY_FILE_VAR),
            ),
            (Some(ca), Some(cert), Some(bad_key), InvalidClientKey),
            (
                Some(ca),
                Some(ed25519_cert.as_bytes()),
                Some(mismatched.as_bytes()),
                ClientKeyMismatch,
            ),
            (
                Some(ca),
                Some(cert),
                Some(other_key.as_bytes()),
                ClientKeyMismatch,
            ),
        ];
        for (index, (ca, cert, key, expected)) in cases.into_iter().enumerate() {
            let error = with_files(ca, cert, key).unwrap_err();
            assert_eq!(error, expected, "case {index}");
            let message = error.to_string();
            for marker in [CA_PATH, CERT_PATH, KEY_PATH, "BEGIN", "AAAA", ENDPOINT] {
                assert!(!message.contains(marker), "{message}");
            }
        }
    }

    /// `pem` with its `CERTIFICATE` labels replaced by `label`.
    fn relabel(pem: &str, label: &str) -> String {
        pem.replace("BEGIN CERTIFICATE", &format!("BEGIN {label}"))
            .replace("END CERTIFICATE", &format!("END {label}"))
    }

    #[test]
    fn a_section_with_another_label_is_refused() {
        let fixture = Fixture::load();
        let ca = fixture.certificate("server_ca");
        let cert = fixture.certificate("client_p256");
        let key = fixture.private_key("client_p256");
        let encrypted = fixture.private_key("client_ed25519_encrypted");
        let trusted = relabel(&ca, "TRUSTED CERTIFICATE");
        // The PEM parser skips both labels: without the label check, each
        // of these files would be read as its other sections.
        assert!(encrypted.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        let indented = format!(" {}", encrypted);
        use SinkConfigError::*;
        let cases: Vec<(String, String, String, SinkConfigError)> = vec![
            (
                ca.clone() + &encrypted,
                cert.clone(),
                key.clone(),
                InvalidPem(CA_FILE_VAR),
            ),
            (
                ca.clone() + &trusted,
                cert.clone(),
                key.clone(),
                InvalidPem(CA_FILE_VAR),
            ),
            (
                trusted.clone(),
                cert.clone(),
                key.clone(),
                InvalidPem(CA_FILE_VAR),
            ),
            (
                ca.clone() + &indented,
                cert.clone(),
                key.clone(),
                InvalidPem(CA_FILE_VAR),
            ),
            (
                ca.clone(),
                cert.clone() + &encrypted,
                key.clone(),
                InvalidPem(CLIENT_CERT_FILE_VAR),
            ),
            (
                ca.clone(),
                cert.clone() + &key,
                key.clone(),
                InvalidPem(CLIENT_CERT_FILE_VAR),
            ),
            (
                ca.clone(),
                cert.clone(),
                encrypted.clone() + &key,
                InvalidPem(CLIENT_KEY_FILE_VAR),
            ),
            (
                ca.clone(),
                cert.clone(),
                key.clone() + &trusted,
                InvalidPem(CLIENT_KEY_FILE_VAR),
            ),
            (
                ca.clone(),
                cert.clone(),
                key.clone() + &relabel(&cert, "PUBLIC KEY"),
                InvalidPem(CLIENT_KEY_FILE_VAR),
            ),
        ];
        for (index, (ca, cert, key, expected)) in cases.into_iter().enumerate() {
            let error = with_files(
                Some(ca.as_bytes()),
                Some(cert.as_bytes()),
                Some(key.as_bytes()),
            )
            .unwrap_err();
            assert_eq!(error, expected, "case {index}");
        }
    }

    #[test]
    fn a_begin_line_with_trailing_text_is_refused() {
        let fixture = Fixture::load();
        let ca = fixture.certificate("server_ca");
        let cert = fixture.certificate("client_p256");
        let key = fixture.private_key("client_p256");
        let trusted = relabel(&ca, "TRUSTED CERTIFICATE");
        let begin = |pem: &str, label: &str, tail: &str| {
            let line = format!("-----BEGIN {label}-----");
            pem.replacen(&line, &format!("{line}{tail}"), 1)
        };
        use SinkConfigError::*;
        let cases: Vec<(String, String, String, SinkConfigError)> = vec![
            (
                begin(&ca, "CERTIFICATE", " extra"),
                cert.clone(),
                key.clone(),
                InvalidPem(CA_FILE_VAR),
            ),
            (
                begin(&ca, "CERTIFICATE", "junk"),
                cert.clone(),
                key.clone(),
                InvalidPem(CA_FILE_VAR),
            ),
            (
                ca.clone() + &begin(&trusted, "TRUSTED CERTIFICATE", " extra"),
                cert.clone(),
                key.clone(),
                InvalidPem(CA_FILE_VAR),
            ),
            (
                ca.clone(),
                begin(&cert, "CERTIFICATE", "junk"),
                key.clone(),
                InvalidPem(CLIENT_CERT_FILE_VAR),
            ),
            (
                ca.clone(),
                cert.clone(),
                begin(&key, "PRIVATE KEY", " extra"),
                InvalidPem(CLIENT_KEY_FILE_VAR),
            ),
        ];
        for (index, (ca, cert, key, expected)) in cases.into_iter().enumerate() {
            assert!(
                [&ca, &cert, &key]
                    .iter()
                    .any(|pem| pem.contains("----- extra") || pem.contains("-----junk")),
                "case {index} has the trailing text"
            );
            let error = with_files(
                Some(ca.as_bytes()),
                Some(cert.as_bytes()),
                Some(key.as_bytes()),
            )
            .unwrap_err();
            assert_eq!(error, expected, "case {index}");
        }
    }

    #[test]
    fn every_certificate_of_the_client_chain_is_parsed() {
        let fixture = Fixture::load();
        let ca = fixture.certificate("server_ca");
        let leaf = fixture.certificate("client_p256");
        let key = fixture.private_key("client_p256");
        let intermediate = fixture.certificate("client_ca");
        // A DER length that overruns the certificate (valid base64).
        let bad_length = intermediate.replacen("\nMII", "\nMIJ", 1);
        assert_ne!(bad_length, intermediate);
        // One base64 line (48 bytes) cut out of the middle.
        let mut lines: Vec<&str> = intermediate.lines().collect();
        lines.remove(3);
        let truncated = lines.join("\n") + "\n";
        let not_der = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        for (index, bad) in [bad_length.as_str(), &truncated, not_der]
            .iter()
            .enumerate()
        {
            for chain in [leaf.clone() + bad, leaf.clone() + &intermediate + bad] {
                let error = with_files(
                    Some(ca.as_bytes()),
                    Some(chain.as_bytes()),
                    Some(key.as_bytes()),
                )
                .unwrap_err();
                assert_eq!(
                    error,
                    SinkConfigError::InvalidCertificate(CLIENT_CERT_FILE_VAR),
                    "case {index}"
                );
            }
        }
    }

    #[test]
    fn line_ends_and_trailing_white_space_the_parser_reads_are_accepted() {
        let fixture = Fixture::load();
        let ca = fixture.certificate("server_ca");
        let cert = fixture.certificate("client_p256");
        let key = fixture.private_key("client_p256");
        let variants: [fn(&str) -> String; 3] = [
            |pem| pem.replace('\n', "\r\n"),
            |pem| pem.replace('\n', "\r"),
            |pem| pem.replacen("-----\n", "-----  \n", 1),
        ];
        for (index, variant) in variants.iter().enumerate() {
            let config = with_files(
                Some(variant(&ca).as_bytes()),
                Some(variant(&cert).as_bytes()),
                Some(variant(&key).as_bytes()),
            )
            .unwrap_or_else(|error| panic!("variant {index}: {error}"))
            .unwrap();
            assert_eq!(config.ca_sha256.len(), 1);
        }
    }

    /// A fresh directory for one test's files.
    fn scratch_directory(name: &str) -> std::path::PathBuf {
        let directory =
            std::env::temp_dir().join(format!("skyoauth-audit-sink-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    /// Reads a minimal configuration through the file system, with the CA
    /// file at `ca`.
    fn from_file_system(ca: &Path) -> Result<Option<SinkConfig>, SinkConfigError> {
        let ca = ca.to_str().unwrap().to_owned();
        SinkConfig::from_lookup(move |var: &str| match var {
            ENDPOINT_VAR => Some(ENDPOINT.into()),
            CA_FILE_VAR => Some(ca.clone().into()),
            _ => None,
        })
    }

    #[test]
    fn a_fifo_a_device_and_a_directory_are_refused_without_blocking() {
        let directory = scratch_directory("not-regular");
        let fifo = directory.join("ca.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo runs");
        assert!(status.success());
        // Opening a FIFO for reading blocks until a writer comes: a reader
        // that opens it first never returns, so the read runs in a thread
        // and the test fails on a timeout instead of hanging.
        let (sender, receiver) = std::sync::mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || {
            let _ = sender.send(from_file_system(&path).map(|_| ()));
        });
        let result = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("a FIFO is refused without blocking");
        assert_eq!(result, Err(SinkConfigError::Unreadable(CA_FILE_VAR)));
        for path in [Path::new("/dev/zero"), directory.as_path()] {
            assert_eq!(
                from_file_system(path).unwrap_err(),
                SinkConfigError::Unreadable(CA_FILE_VAR),
                "{}",
                path.display()
            );
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_file_larger_than_1_mib_is_refused() {
        let fixture = Fixture::load();
        let directory = scratch_directory("size");
        let ca = fixture.certificate("server_ca");
        let at_limit = directory.join("at-limit.pem");
        std::fs::write(&at_limit, padded(&ca, ONE_MIB)).unwrap();
        let config = from_file_system(&at_limit).unwrap().unwrap();
        assert_eq!(config.ca_sha256.len(), 1);
        let over = directory.join("over.pem");
        std::fs::write(&over, padded(&ca, ONE_MIB + 1)).unwrap();
        let error = from_file_system(&over).unwrap_err();
        assert_eq!(error, SinkConfigError::TooLarge(CA_FILE_VAR));
        let message = error.to_string();
        assert!(message.starts_with("the file named by SKYOAUTH_AUDIT_SINK_CA_FILE"));
        assert!(!message.contains(directory.to_str().unwrap()), "{message}");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The documented bound of a file the sink reads, 1 MiB, written out
    /// here and not taken from [`MAX_FILE_SIZE`], so that a change of that
    /// constant fails the boundary tests (the contract is
    /// `docs/proposals/audit-sink-forwarder.md`).
    const ONE_MIB: u64 = 1_048_576;

    /// `pem` padded with blank lines to `size` bytes: the same PEM, so a
    /// file of [`ONE_MIB`] bytes passes the size check and is read.
    fn padded(pem: &str, size: u64) -> Vec<u8> {
        let mut bytes = pem.as_bytes().to_vec();
        bytes.resize(usize::try_from(size).unwrap(), b'\n');
        bytes
    }

    /// The mutual TLS configuration with the file of `var` (the client
    /// certificate or key file, at `path`) padded to 1 MiB is read whole,
    /// and to one byte more is refused as too large, naming `var` and not
    /// the path.
    fn refuses_a_client_file_over_1_mib(var: &'static str, path: &str) {
        let fixture = Fixture::load();
        let ca = fixture.certificate("server_ca");
        let cert = fixture.certificate("client_p256");
        let key = fixture.private_key("client_p256");
        let with_size = |size: u64| {
            let (cert, key) = match var {
                CLIENT_CERT_FILE_VAR => (padded(&cert, size), key.clone().into_bytes()),
                CLIENT_KEY_FILE_VAR => (cert.clone().into_bytes(), padded(&key, size)),
                _ => unreachable!("{var} is not a client file variable"),
            };
            with_files(Some(ca.as_bytes()), Some(&cert), Some(&key))
        };
        let config = with_size(ONE_MIB).unwrap().unwrap();
        assert_eq!(config.client_cert_sha256.as_ref().unwrap().len(), 1);
        let error = with_size(ONE_MIB + 1).unwrap_err();
        assert_eq!(error, SinkConfigError::TooLarge(var));
        assert_eq!(error.variable(), var);
        let message = error.to_string();
        assert_eq!(
            message,
            format!("the file named by {var} is larger than 1 MiB")
        );
        assert!(!message.contains(path), "{message}");
    }

    #[test]
    fn a_client_certificate_file_larger_than_1_mib_is_refused() {
        refuses_a_client_file_over_1_mib(CLIENT_CERT_FILE_VAR, CERT_PATH);
    }

    #[test]
    fn a_client_key_file_larger_than_1_mib_is_refused() {
        refuses_a_client_file_over_1_mib(CLIENT_KEY_FILE_VAR, KEY_PATH);
    }

    /// Reads a configuration from `vars`, raw OS strings, with the files of
    /// `files`, keyed by the bytes of their paths.
    #[cfg(unix)]
    fn read_os(
        vars: &[(&str, OsString)],
        files: &HashMap<Vec<u8>, Vec<u8>>,
    ) -> Result<Option<SinkConfig>, SinkConfigError> {
        use std::os::unix::ffi::OsStrExt as _;
        SinkConfig::from_lookup_with_files(
            |var| {
                vars.iter()
                    .find(|(name, _)| *name == var)
                    .map(|(_, value)| value.clone())
            },
            |path| files.get(path.as_os_str().as_bytes()).cloned(),
        )
    }

    #[cfg(unix)]
    #[test]
    fn values_that_are_not_unicode_are_never_taken_as_unset() {
        use std::os::unix::ffi::OsStringExt as _;
        let fixture = Fixture::load();
        let raw = |bytes: &[u8]| OsString::from_vec(bytes.to_vec());
        let text = |text: &str| OsString::from(text);
        // File paths are native paths: they need not be Unicode.
        let (ca, cert, key) = (
            b"/etc/sink/ca-\xff.pem".to_vec(),
            b"/etc/sink/cert-\xfe.pem".to_vec(),
            b"/etc/sink/key-\xfd.pem".to_vec(),
        );
        let files = HashMap::from([
            (ca.clone(), fixture.certificate("server_ca").into_bytes()),
            (
                cert.clone(),
                fixture.certificate("client_p256").into_bytes(),
            ),
            (key.clone(), fixture.private_key("client_p256").into_bytes()),
        ]);
        let config = read_os(
            &[
                (ENDPOINT_VAR, text(ENDPOINT)),
                (CA_FILE_VAR, raw(&ca)),
                (CLIENT_CERT_FILE_VAR, raw(&cert)),
                (CLIENT_KEY_FILE_VAR, raw(&key)),
            ],
            &files,
        )
        .unwrap()
        .unwrap();
        assert_eq!(config.ca_sha256.len(), 1);
        assert!(config.client_cert_sha256.is_some(), "client auth is kept");

        // Text values that are not Unicode are invalid, not unset.
        let bad = raw(b"sink\xff.example");
        let bad_endpoint = raw(b"sink\xff.example:6514");
        use SinkConfigError::*;
        let cases: Vec<(Vec<(&str, OsString)>, SinkConfigError)> = vec![
            (
                vec![
                    (ENDPOINT_VAR, text(ENDPOINT)),
                    (CA_FILE_VAR, raw(&ca)),
                    (SERVER_NAME_VAR, bad.clone()),
                ],
                InvalidServerName,
            ),
            (
                vec![
                    (ENDPOINT_VAR, bad_endpoint.clone()),
                    (CA_FILE_VAR, raw(&ca)),
                ],
                InvalidEndpoint,
            ),
            (vec![(CA_FILE_VAR, raw(&ca))], Missing(ENDPOINT_VAR)),
            (vec![(SERVER_NAME_VAR, bad.clone())], Missing(ENDPOINT_VAR)),
            (
                vec![
                    (ENDPOINT_VAR, text(ENDPOINT)),
                    (CA_FILE_VAR, raw(&ca)),
                    (CLIENT_CERT_FILE_VAR, raw(&cert)),
                ],
                Missing(CLIENT_KEY_FILE_VAR),
            ),
        ];
        for (index, (vars, expected)) in cases.iter().enumerate() {
            let error = read_os(vars, &files).unwrap_err();
            assert_eq!(&error, expected, "case {index}");
            let message = error.to_string();
            assert!(!message.contains(".example"), "{message}");
            assert!(!message.contains('\u{fffd}'), "{message}");
        }
    }

    #[test]
    fn from_lookup_reads_the_files_from_the_file_system() {
        let fixture = Fixture::load();
        let directory =
            std::env::temp_dir().join(format!("skyoauth-audit-sink-config-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let ca = directory.join("ca.pem");
        std::fs::write(&ca, fixture.certificate("server_ca")).unwrap();
        let ca = ca.to_str().unwrap().to_owned();
        let missing = directory.join("missing.pem").to_str().unwrap().to_owned();
        let lookup = |ca: &str| {
            let ca = ca.to_owned();
            move |var: &str| match var {
                ENDPOINT_VAR => Some(ENDPOINT.into()),
                CA_FILE_VAR => Some(ca.clone().into()),
                _ => None,
            }
        };
        let config = SinkConfig::from_lookup(lookup(&ca)).unwrap().unwrap();
        assert_eq!(config.ca_sha256.len(), 1);
        assert_eq!(
            SinkConfig::from_lookup(lookup(&missing)).unwrap_err(),
            SinkConfigError::Unreadable(CA_FILE_VAR)
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn the_digest_matches_independently_computed_values() {
        let fixture = Fixture::load();
        let config = with_endpoint(ENDPOINT).unwrap().unwrap();
        assert_eq!(
            config.canonical_json(),
            "{\"ca_sha256\":[\"28b3af5a5545eb43635f600ea71b1503886f99d9681c9f3f504e5134f194edc9\"],\
             \"client_cert_sha256\":null,\"endpoint\":\"sink.example:6514\",\
             \"server_name\":\"sink.example\"}"
        );
        assert_eq!(
            hex(&config.digest()),
            "e422faa0299d035f32b8ccdf8b499e01a05de2b2d467beaa6d6916111f8b0b85"
        );

        // Two CAs out of order with a duplicate, a two-certificate client
        // chain, an IPv6 endpoint in non-canonical text and a server name in
        // mixed case.
        let ca = fixture.certificate("unrelated_ca")
            + &fixture.certificate("server_ca")
            + &fixture.certificate("server_ca");
        let chain = fixture.certificate("client_p256") + &fixture.certificate("client_ca");
        let files = HashMap::from([
            (CA_PATH, ca.into_bytes()),
            (CERT_PATH, chain.into_bytes()),
            (KEY_PATH, fixture.private_key("client_p256").into_bytes()),
        ]);
        let config = read(
            &[
                (ENDPOINT_VAR, "[2001:0DB8:0::1]:6514"),
                (CA_FILE_VAR, CA_PATH),
                (SERVER_NAME_VAR, "SINK.example"),
                (CLIENT_CERT_FILE_VAR, CERT_PATH),
                (CLIENT_KEY_FILE_VAR, KEY_PATH),
            ],
            &files,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            hex(&config.digest()),
            "88fc68ed14de28bb906747d1997595f5aac3812138dac5edb71a4c2064de5f66"
        );
    }

    #[test]
    fn the_digest_covers_what_it_names_and_nothing_else() {
        let fixture = Fixture::load();
        let digest = |vars: &[(&str, &str)], files: &HashMap<&str, Vec<u8>>| {
            read(vars, files).unwrap().unwrap().digest()
        };
        let base_files = files(&fixture);
        let minimal = [(ENDPOINT_VAR, ENDPOINT), (CA_FILE_VAR, CA_PATH)];
        let base = digest(&minimal, &base_files);

        // Not covered: the case of the host, an explicit server name equal
        // to the default, the file paths, the private key's encoding.
        assert_eq!(
            digest(
                &[(ENDPOINT_VAR, "SINK.EXAMPLE:6514"), (CA_FILE_VAR, CA_PATH)],
                &base_files
            ),
            base
        );
        assert_eq!(
            digest(
                &[
                    (ENDPOINT_VAR, ENDPOINT),
                    (CA_FILE_VAR, CA_PATH),
                    (SERVER_NAME_VAR, "sink.example"),
                ],
                &base_files
            ),
            base
        );
        let moved = HashMap::from([("/other/ca.pem", base_files[CA_PATH].clone())]);
        assert_eq!(
            digest(
                &[(ENDPOINT_VAR, ENDPOINT), (CA_FILE_VAR, "/other/ca.pem")],
                &moved
            ),
            base
        );
        let mutual = [
            (ENDPOINT_VAR, ENDPOINT),
            (CA_FILE_VAR, CA_PATH),
            (CLIENT_CERT_FILE_VAR, CERT_PATH),
            (CLIENT_KEY_FILE_VAR, KEY_PATH),
        ];
        let with_client = digest(&mutual, &base_files);
        let mut sec1 = base_files.clone();
        sec1.insert(
            KEY_PATH,
            fixture.private_key("client_p256_sec1").into_bytes(),
        );
        assert_eq!(digest(&mutual, &sec1), with_client);

        // The sink identity is the parsed endpoint and server name alone: no
        // TLS material changes it, another spelling of either does not, and
        // another port, host or server name does.
        let identity = |vars: &[(&str, &str)], files: &HashMap<&'static str, Vec<u8>>| {
            read(vars, files).unwrap().unwrap().identity()
        };
        let same = identity(&minimal, &base_files);
        assert_ne!(same, base);
        assert_eq!(identity(&mutual, &base_files), same);
        let mut other_ca = base_files.clone();
        other_ca.insert(CA_PATH, fixture.certificate("unrelated_ca").into_bytes());
        assert_eq!(identity(&minimal, &other_ca), same);
        assert_eq!(
            identity(
                &[
                    (ENDPOINT_VAR, "SINK.Example:6514"),
                    (CA_FILE_VAR, CA_PATH),
                    (SERVER_NAME_VAR, "sink.example"),
                ],
                &base_files
            ),
            same
        );
        for vars in [
            [(ENDPOINT_VAR, "sink.example:6515"), (CA_FILE_VAR, CA_PATH)],
            [(ENDPOINT_VAR, "sink2.example:6514"), (CA_FILE_VAR, CA_PATH)],
        ] {
            assert_ne!(identity(&vars, &base_files), same, "{vars:?}");
        }
        let named = [
            (ENDPOINT_VAR, ENDPOINT),
            (CA_FILE_VAR, CA_PATH),
            (SERVER_NAME_VAR, "other.example"),
        ];
        assert_ne!(identity(&named, &base_files), same);

        // Covered: the port, the host, the server name, the CAs, the
        // client chain and its order.
        let differs = |other: [u8; 32]| assert_ne!(other, base);
        differs(digest(
            &[(ENDPOINT_VAR, "sink.example:6515"), (CA_FILE_VAR, CA_PATH)],
            &base_files,
        ));
        differs(digest(
            &[(ENDPOINT_VAR, "sink2.example:6514"), (CA_FILE_VAR, CA_PATH)],
            &base_files,
        ));
        differs(digest(
            &[
                (ENDPOINT_VAR, ENDPOINT),
                (CA_FILE_VAR, CA_PATH),
                (SERVER_NAME_VAR, "other.example"),
            ],
            &base_files,
        ));
        let mut rotated = base_files.clone();
        rotated.insert(CA_PATH, fixture.certificate("unrelated_ca").into_bytes());
        differs(digest(&minimal, &rotated));
        differs(with_client);
        let mut chain = base_files.clone();
        chain.insert(
            CERT_PATH,
            (fixture.certificate("client_p256") + &fixture.certificate("client_ca")).into_bytes(),
        );
        let in_order = digest(&mutual, &chain);
        assert_ne!(in_order, with_client);
        let mut reordered = base_files.clone();
        reordered.insert(
            CERT_PATH,
            (fixture.certificate("client_ca") + &fixture.certificate("client_p256")).into_bytes(),
        );
        // The chain must start with the leaf, so the reversed file does not
        // match the key; the order is covered through `canonical_json`.
        assert_eq!(
            read(&mutual, &reordered).unwrap_err(),
            SinkConfigError::ClientKeyMismatch
        );
        let config = read(&mutual, &chain).unwrap().unwrap();
        let hashes = config.client_cert_sha256.as_ref().unwrap();
        assert_eq!(
            hashes[0],
            sha256_hex(
                &CertificateDer::from_pem_slice(fixture.certificate("client_p256").as_bytes())
                    .unwrap()
            )
        );
        // After the leaf, the chain's order is the file's.
        let three = |second: &str, third: &str| {
            let mut files = base_files.clone();
            let chain = fixture.certificate("client_p256")
                + &fixture.certificate(second)
                + &fixture.certificate(third);
            files.insert(CERT_PATH, chain.into_bytes());
            digest(&mutual, &files)
        };
        assert_ne!(
            three("client_ca", "server_ca"),
            three("server_ca", "client_ca")
        );
    }

    #[test]
    fn debug_shows_no_endpoint_name_path_or_key() {
        let fixture = Fixture::load();
        let config = read(
            &[
                (ENDPOINT_VAR, "sentinel-host.example:6599"),
                (CA_FILE_VAR, CA_PATH),
                (SERVER_NAME_VAR, "sentinel-name.example"),
                (CLIENT_CERT_FILE_VAR, CERT_PATH),
                (CLIENT_KEY_FILE_VAR, KEY_PATH),
            ],
            &files(&fixture),
        )
        .unwrap()
        .unwrap();
        let debug = format!("{config:?}");
        assert_eq!(
            debug,
            "SinkConfig { ca_certificates: 1, client_auth: true, .. }"
        );
        for marker in ["sentinel", "6599", "path-marker", "/etc"] {
            assert!(!debug.contains(marker), "{debug}");
        }
    }

    // The previous sink (D6d).

    /// Reads the previous sink's configuration from `vars`.
    fn read_previous(
        vars: &[(&str, &str)],
        files: &HashMap<&str, Vec<u8>>,
    ) -> Result<Option<SinkConfig>, PreviousConfigError> {
        SinkConfig::previous_from_lookup_with_files(
            |var| {
                vars.iter()
                    .find(|(name, _)| *name == var)
                    .map(|(_, value)| OsString::from(value))
            },
            |path| files.get(path.to_str().unwrap()).cloned(),
        )
    }

    /// The previous sink's variables are the sink's five with the
    /// `PREVIOUS_` prefix, read by the same rules: the same values give the
    /// same digest, the sink's own variables are not read, and none set is
    /// no previous sink.
    #[test]
    fn the_previous_sink_is_read_from_its_own_variables_by_the_same_rules() {
        let fixture = Fixture::load();
        let files = files(&fixture);
        let current = [
            (ENDPOINT_VAR, "sink.example:6514"),
            (CA_FILE_VAR, CA_PATH),
            (SERVER_NAME_VAR, "name.example"),
            (CLIENT_CERT_FILE_VAR, CERT_PATH),
            (CLIENT_KEY_FILE_VAR, KEY_PATH),
        ];
        let previous: Vec<(&str, &str)> = current
            .iter()
            .map(|(var, value)| (previous_var(var).unwrap(), *value))
            .collect();
        assert_eq!(
            previous.iter().map(|(var, _)| *var).collect::<Vec<_>>(),
            [
                "SKYOAUTH_AUDIT_SINK_PREVIOUS_ENDPOINT",
                "SKYOAUTH_AUDIT_SINK_PREVIOUS_CA_FILE",
                "SKYOAUTH_AUDIT_SINK_PREVIOUS_SERVER_NAME",
                "SKYOAUTH_AUDIT_SINK_PREVIOUS_CLIENT_CERT_FILE",
                "SKYOAUTH_AUDIT_SINK_PREVIOUS_CLIENT_KEY_FILE",
            ]
        );
        let sink = read(&current, &files).unwrap().unwrap();
        let old = read_previous(&previous, &files).unwrap().unwrap();
        assert_eq!(old.digest(), sink.digest());
        assert!(old.client_cert_sha256.is_some());
        // The sink's own variables are not the previous sink's, and the
        // previous sink's are not the sink's.
        assert!(read_previous(&current, &files).unwrap().is_none());
        assert!(read(&previous, &files).unwrap().is_none());
        assert!(read_previous(&[], &files).unwrap().is_none());
        let empty: Vec<(&str, &str)> = previous.iter().map(|(var, _)| (*var, "")).collect();
        assert!(read_previous(&empty, &files).unwrap().is_none());
        // Another endpoint, another digest.
        let other = read_previous(
            &[
                (PREVIOUS_ENDPOINT_VAR, "sink.example:6515"),
                (PREVIOUS_CA_FILE_VAR, CA_PATH),
            ],
            &files,
        )
        .unwrap()
        .unwrap();
        assert_ne!(other.digest(), sink.digest());
    }

    /// A partial or invalid previous configuration is the sink's error,
    /// naming the previous sink's variable in its text, its `variable` and
    /// its `Debug`, never a value or the sink's own variable.
    #[test]
    fn a_previous_configuration_error_names_the_previous_variable_and_no_value() {
        let fixture = Fixture::load();
        let files = files(&fixture);
        let cases: [(Vec<(&str, &str)>, &str); 6] = [
            (
                vec![(PREVIOUS_ENDPOINT_VAR, "sentinel-host.example:6599")],
                PREVIOUS_CA_FILE_VAR,
            ),
            (
                vec![(PREVIOUS_SERVER_NAME_VAR, "sentinel-name.example")],
                PREVIOUS_ENDPOINT_VAR,
            ),
            (
                vec![
                    (PREVIOUS_ENDPOINT_VAR, "sentinel-host.example:99999"),
                    (PREVIOUS_CA_FILE_VAR, CA_PATH),
                ],
                PREVIOUS_ENDPOINT_VAR,
            ),
            (
                vec![
                    (PREVIOUS_ENDPOINT_VAR, "sentinel-host.example:6599"),
                    (PREVIOUS_CA_FILE_VAR, "/etc/sink/missing-path-marker.pem"),
                ],
                PREVIOUS_CA_FILE_VAR,
            ),
            (
                vec![
                    (PREVIOUS_ENDPOINT_VAR, "sentinel-host.example:6599"),
                    (PREVIOUS_CA_FILE_VAR, CA_PATH),
                    (PREVIOUS_CLIENT_CERT_FILE_VAR, CERT_PATH),
                ],
                PREVIOUS_CLIENT_KEY_FILE_VAR,
            ),
            (
                vec![
                    (PREVIOUS_ENDPOINT_VAR, "sentinel-host.example:6599"),
                    (PREVIOUS_CA_FILE_VAR, CA_PATH),
                    (PREVIOUS_CLIENT_CERT_FILE_VAR, CERT_PATH),
                    (PREVIOUS_CLIENT_KEY_FILE_VAR, CA_PATH),
                ],
                PREVIOUS_CLIENT_KEY_FILE_VAR,
            ),
        ];
        for (vars, named) in cases {
            let error = read_previous(&vars, &files).unwrap_err();
            let (text, debug) = (error.to_string(), format!("{error:?}"));
            assert_eq!(error.variable(), named, "{text}");
            assert!(text.contains(named), "{text}");
            assert_eq!(debug, format!("PreviousConfigError({named:?})"));
            // (The endpoint error's fixed text shows the example
            // `[::1]:6514`; the port given is 6599.)
            for marker in ["sentinel", "6599", "99999", "path-marker", "/etc"] {
                assert!(!text.contains(marker) && !debug.contains(marker), "{text}");
            }
            // Every variable it names is the previous sink's.
            for (current, _) in PREVIOUS_VARS {
                assert!(
                    !text
                        .replace("SKYOAUTH_AUDIT_SINK_PREVIOUS_", "")
                        .contains(current),
                    "{text}"
                );
            }
        }
        // Each error's variable maps to its previous counterpart.
        let mismatch = PreviousConfigError(SinkConfigError::ClientKeyMismatch);
        assert_eq!(mismatch.variable(), PREVIOUS_CLIENT_KEY_FILE_VAR);
        assert!(
            mismatch
                .to_string()
                .contains(&format!("named by {PREVIOUS_CLIENT_CERT_FILE_VAR}")),
            "{mismatch}"
        );
        assert_eq!(
            PreviousConfigError(SinkConfigError::InvalidServerName).variable(),
            PREVIOUS_SERVER_NAME_VAR
        );
    }
}
