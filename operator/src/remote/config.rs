//! The values of the connection flags of a `remote` command
//! (`docs/proposals/operator-cli-remote.md`, "Commands", "HTTP" and
//! "Timeouts"): `--endpoint HOST:PORT`, `--server-name NAME` and
//! `--instance-id UUID`, and the default waits; and the path values of
//! the S9b commands (`--tenant`, `--operation`, `--source`, `--after`,
//! [`PathValue`]), and an approve's `--request-digest` ([`RequestDigest`])
//! and `--expected-revision` ([`ExpectedRevision`]), and the default waits
//! of each command class; and a principal's `--name` ([`PrincipalName`],
//! S10b-6), and a trust keyset's ([`KeysetName`]). Each is parsed from the
//! text of its flag alone:
//! no name is resolved, nothing is read.
//!
//! No type here shows its value: `Debug` prints the type's name only, and
//! no type implements `Display`, so the endpoint, the server name and the
//! instance ID given on the command line never reach a message by these
//! types. An error ([`ValueError`]) names the kind of the failure, never
//! the value.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

/// The default of `--total-wait`: the whole command's deadline, 300 s, the
/// lead's ruling of 2026-12-12 ("Total wait, derived"), sized for the
/// longest command, an approve.
pub const DEFAULT_TOTAL_WAIT: Duration = Duration::from_secs(300);

/// The default of `--idle-wait` for a read command (`remote status`
/// included): the read class's request deadline at the listener's default
/// bounds, 50 s, plus a 10 s margin ("Idle wait per command class").
pub const READ_IDLE_WAIT: Duration = Duration::from_secs(60);

/// The read class's request deadline at the listener's default bounds,
/// 50 s (S7's numbers, "Timeouts"): the listener may take that long to
/// read a request and answer it.
pub const READ_REQUEST_DEADLINE: Duration = Duration::from_secs(50);

/// The shortest `--total-wait` and `--idle-wait` of a read command, 51 s:
/// both waits must exceed the read class's request deadline (the lead's
/// ruling of 2026-12-12, "Timeouts"; "Idle wait per command class": the
/// client never uses an idle wait below it), so a shorter wait is a usage
/// error ("a wait out of range"), refused before any file is read.
pub const MIN_READ_WAIT: Duration = Duration::from_secs(READ_REQUEST_DEADLINE.as_secs() + 1);

/// The default of `--idle-wait` for `remote operations cancel` and
/// `reject`: the write class's request deadline (a write: its credential
/// check before the body is read, then its transaction,
/// [`WRITE_REQUEST_DEADLINE`]) plus a 10 s margin ("Idle wait per command
/// class").
pub const WRITE_IDLE_WAIT: Duration = Duration::from_secs(100);

/// The write class's request deadline at the listener's default bounds,
/// 90 s (S7's numbers, "Idle wait per command class").
pub const WRITE_REQUEST_DEADLINE: Duration = Duration::from_secs(90);

/// The shortest waits of `remote operations cancel` and `reject`, 91 s:
/// over the write class's request deadline.
pub const MIN_WRITE_WAIT: Duration = Duration::from_secs(WRITE_REQUEST_DEADLINE.as_secs() + 1);

/// The default of `--idle-wait` for `remote keyset-versions create`: the
/// keyset version create class's request deadline
/// ([`KEYSET_CREATE_REQUEST_DEADLINE`]) plus a 10 s margin ("Idle wait per
/// command class").
pub const KEYSET_CREATE_IDLE_WAIT: Duration = Duration::from_secs(100);

/// The keyset version create class's request deadline at the listener's
/// default bounds, 90 s (S7's numbers, "Idle wait per command class").
pub const KEYSET_CREATE_REQUEST_DEADLINE: Duration = Duration::from_secs(90);

/// The shortest waits of `remote keyset-versions create`, 91 s: over the
/// keyset version create class's request deadline.
pub const MIN_KEYSET_CREATE_WAIT: Duration =
    Duration::from_secs(KEYSET_CREATE_REQUEST_DEADLINE.as_secs() + 1);

/// The default of `--idle-wait` for `remote operations approve`: the
/// approve class's request deadline ([`APPROVE_REQUEST_DEADLINE`]) plus a
/// 10 s margin ("Idle wait per command class": the longest class a
/// command's phases reach decides it).
pub const APPROVE_IDLE_WAIT: Duration = Duration::from_secs(140);

/// The approve class's request deadline at the listener's default bounds,
/// 130 s (S7's numbers, "Idle wait per command class").
pub const APPROVE_REQUEST_DEADLINE: Duration = Duration::from_secs(130);

/// The shortest waits of `remote operations approve`, 131 s: over the
/// approve class's request deadline.
pub const MIN_APPROVE_WAIT: Duration = Duration::from_secs(APPROVE_REQUEST_DEADLINE.as_secs() + 1);

/// The longest `--total-wait` and `--idle-wait`, 1,000,000,000 s (about 31
/// years). The proposal sets no upper bound; this cap is the client's own,
/// far above any real wait and far below what the monotonic clock can add
/// on every platform, so a deadline is always a point in time. A longer
/// wait is a usage error, refused before any file is read.
pub const MAX_WAIT: Duration = Duration::from_secs(1_000_000_000);

/// The longest DNS name, in bytes (RFC 1035 section 2.3.4, without the
/// root's trailing dot).
const MAX_DNS_NAME_BYTES: usize = 253;

/// The longest DNS label, in bytes.
const MAX_DNS_LABEL_BYTES: usize = 63;

/// The bytes of a lowercase hyphenated UUID.
const UUID_BYTES: usize = 36;

/// The positions of a UUID's hyphens.
const UUID_HYPHENS: [usize; 4] = [8, 13, 18, 23];

/// Why a flag's value is refused: a usage error (exit 2). Carries no byte of
/// the value: `Debug` names the variant, `Display` is a fixed text, which
/// the caller prefixes with the flag's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValueError {
    /// `--endpoint` is not `HOST:PORT`, or its host is not a DNS name, an
    /// IPv4 address or a bracketed IPv6 address.
    Endpoint,
    /// `--endpoint`'s port is not 1 to 65535 in its shortest decimal form.
    Port,
    /// `--server-name` is not a DNS name or an IP address.
    ServerName,
    /// `--instance-id` is not a lowercase hyphenated UUID.
    InstanceId,
    /// A path value (`--tenant`, `--operation`, `--source`, `--after`) is
    /// not 1 to 128 bytes of `0-9`, `a-z`, `_` and `-`.
    PathValue,
    /// `--request-digest` is not canonical unpadded base64url of 32 bytes.
    RequestDigest,
    /// `--expected-revision` is not an integer from 0 to 2^63 - 1 in its
    /// shortest decimal form.
    ExpectedRevision,
    /// `--trust-anchor-ref` is not 1 to 2048 bytes with no space and no
    /// control character ([`TrustAnchorRef`]).
    TrustAnchorRef,
    /// A principal's `--name` is not 1 to 2048 bytes with no control
    /// character ([`PrincipalName`]).
    PrincipalName,
    /// A trust keyset's `--name` is not 1 to 2048 bytes with no space and
    /// no control character ([`KeysetName`]).
    KeysetName,
    /// An issuer key's `--signing-key-reference` is not a plain file name
    /// ([`KeyReference`]).
    KeyReference,
}

impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Endpoint => {
                "not HOST:PORT, HOST a DNS name, an IPv4 address or an IPv6 address in brackets"
            }
            Self::Port => "the port is not from 1 to 65535 in its shortest decimal form",
            Self::ServerName => "not a DNS name or an IP address",
            Self::InstanceId => "not a UUID in lowercase hexadecimal with its four hyphens",
            Self::PathValue => "not 1 to 128 bytes of 0-9, a-z, _ and -",
            Self::RequestDigest => "not canonical unpadded base64url of 32 bytes (43 characters)",
            Self::ExpectedRevision => {
                "not an integer from 0 to 9223372036854775807 in its shortest decimal form"
            }
            Self::TrustAnchorRef => "not 1 to 2048 bytes with no space and no control character",
            Self::PrincipalName => "not 1 to 2048 bytes with no control character",
            Self::KeysetName => "not 1 to 2048 bytes with no space and no control character",
            Self::KeyReference => {
                "not a plain file name: 1 to 255 bytes, neither . nor .., and no /, \\ or NUL"
            }
        })
    }
}

impl std::error::Error for ValueError {}

/// The host of an endpoint.
#[derive(Clone, PartialEq, Eq)]
pub enum Host {
    /// A DNS name, as given (letters in either case; compared
    /// case-insensitively by the TLS client).
    Dns(String),
    /// An IPv4 address in dotted decimal.
    Ipv4(Ipv4Addr),
    /// An IPv6 address, given in brackets.
    Ipv6(Ipv6Addr),
}

impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Host(..)")
    }
}

/// `--endpoint HOST:PORT`: where the admin listener is. `HOST` is a DNS name
/// (labels of letters, digits and inner hyphens, the last not all digits),
/// an IPv4 address in dotted decimal, or an IPv6 address in brackets
/// (`[::1]:8443`), with no zone; `PORT` is 1 to 65535 in its shortest
/// decimal form. There is no default endpoint.
#[derive(Clone, PartialEq, Eq)]
pub struct Endpoint {
    host: Host,
    port: u16,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Endpoint(..)")
    }
}

impl Endpoint {
    /// The endpoint of `text`.
    ///
    /// # Errors
    ///
    /// [`ValueError::Port`] when the port is not 1 to 65535 in its shortest
    /// decimal form, [`ValueError::Endpoint`] for anything else that is not
    /// `HOST:PORT`.
    pub fn parse(text: &str) -> Result<Self, ValueError> {
        let (host, port) = if let Some(rest) = text.strip_prefix('[') {
            let (inside, after) = rest.split_once(']').ok_or(ValueError::Endpoint)?;
            let port = after.strip_prefix(':').ok_or(ValueError::Endpoint)?;
            let address = inside
                .parse::<Ipv6Addr>()
                .map_err(|_| ValueError::Endpoint)?;
            (Host::Ipv6(address), port)
        } else {
            let (host, port) = text.rsplit_once(':').ok_or(ValueError::Endpoint)?;
            // An IPv6 address must be in brackets: a colon left in the host
            // is refused, never split at a guess.
            if host.contains(':') {
                return Err(ValueError::Endpoint);
            }
            let host = match host.parse::<Ipv4Addr>() {
                Ok(address) => Host::Ipv4(address),
                Err(_) if is_dns_name(host) => Host::Dns(host.to_owned()),
                Err(_) => return Err(ValueError::Endpoint),
            };
            (host, port)
        };
        Ok(Self {
            host,
            port: parse_port(port).ok_or(ValueError::Port)?,
        })
    }

    /// The host.
    #[must_use]
    pub const fn host(&self) -> &Host {
        &self.host
    }

    /// The port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

/// `--server-name NAME`: the name the server's certificate must hold, a DNS
/// name or an IP address (an IPv6 address without brackets). Without the
/// flag, the endpoint's host ([`ServerName::of_host`]).
#[derive(Clone, PartialEq, Eq)]
pub enum ServerName {
    /// A DNS name, as given.
    Dns(String),
    /// An IP address.
    Ip(IpAddr),
}

impl fmt::Debug for ServerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerName(..)")
    }
}

impl ServerName {
    /// The server name of `text`.
    ///
    /// # Errors
    ///
    /// [`ValueError::ServerName`] when `text` is not a DNS name (as an
    /// endpoint's host) or an IP address.
    pub fn parse(text: &str) -> Result<Self, ValueError> {
        if let Ok(address) = text.parse::<IpAddr>() {
            return Ok(Self::Ip(address));
        }
        if is_dns_name(text) {
            return Ok(Self::Dns(text.to_owned()));
        }
        Err(ValueError::ServerName)
    }

    /// The default server name: the endpoint's host.
    #[must_use]
    pub fn of_host(host: &Host) -> Self {
        match host {
            Host::Dns(name) => Self::Dns(name.clone()),
            Host::Ipv4(address) => Self::Ip(IpAddr::V4(*address)),
            Host::Ipv6(address) => Self::Ip(IpAddr::V6(*address)),
        }
    }
}

/// `--instance-id UUID`: the expected `instance_id` of the installation, a
/// lowercase hyphenated UUID (identity-registry IR-057), compared byte for
/// byte with the server's, never parsed further: its version and variant
/// are not checked.
#[derive(Clone, PartialEq, Eq)]
pub struct InstanceId(String);

impl fmt::Debug for InstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InstanceId(..)")
    }
}

impl InstanceId {
    /// The instance ID of `text`.
    ///
    /// # Errors
    ///
    /// [`ValueError::InstanceId`] when `text` is not 32 lowercase
    /// hexadecimal digits in the groups 8-4-4-4-12, joined by hyphens.
    pub fn parse(text: &str) -> Result<Self, ValueError> {
        let bytes = text.as_bytes();
        let valid = bytes.len() == UUID_BYTES
            && bytes.iter().enumerate().all(|(at, byte)| {
                if UUID_HYPHENS.contains(&at) {
                    *byte == b'-'
                } else {
                    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
                }
            });
        if valid {
            Ok(Self(text.to_owned()))
        } else {
            Err(ValueError::InstanceId)
        }
    }

    /// The instance ID's text, to compare byte for byte.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A path value: an ID in a request's path (`{tenant}`, `{operation}`,
/// `{source}`) or the `after` cursor of a list's query, from `--tenant`,
/// `--operation`, `--source` or `--after`, or a list's `next`
/// (`docs/proposals/operator-cli-remote.md`, "HTTP", path values). An
/// allowlist, not an ID grammar (identity-registry IR-023 and IR-024: a
/// client never parses an ID or relies on its prefix or length): 1 to
/// [`MAX_PATH_VALUE_BYTES`] bytes, each of `0-9`, `a-z`, `_` or `-`, so no
/// `.`, `/`, `%`, `?`, `#`, CR or LF reaches a request line and nothing
/// needs percent-encoding. Whether it names anything is the server's to
/// say.
#[derive(Clone, PartialEq, Eq)]
pub struct PathValue(String);

/// The longest path value, in bytes.
pub const MAX_PATH_VALUE_BYTES: usize = 128;

impl fmt::Debug for PathValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PathValue(..)")
    }
}

impl PathValue {
    /// The path value of `text`.
    ///
    /// # Errors
    ///
    /// [`ValueError::PathValue`] when `text` is empty, longer than
    /// [`MAX_PATH_VALUE_BYTES`] or holds a byte outside the allowlist.
    pub fn parse(text: &str) -> Result<Self, ValueError> {
        if Self::allows(text.as_bytes()) {
            Ok(Self(text.to_owned()))
        } else {
            Err(ValueError::PathValue)
        }
    }

    /// Whether `bytes` pass the allowlist.
    pub(crate) fn allows(bytes: &[u8]) -> bool {
        (1..=MAX_PATH_VALUE_BYTES).contains(&bytes.len())
            && bytes
                .iter()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'z' | b'_' | b'-'))
    }

    /// The value's text, as given.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A `--trust-anchor-ref` (S9b PR 5d): a credential's trust anchor
/// reference in the service's format, checked before any connection as the
/// service checks it (`service/src/persistence/registry/operator.rs`,
/// `is_valid_trust_anchor_ref`): 1 to [`MAX_TRUST_ANCHOR_REF_BYTES`] bytes,
/// no ASCII space and no character for which [`char::is_control`] holds.
/// Resolved nowhere (its format only). `Debug` prints the type's name only:
/// no message echoes the value.
#[derive(Clone, PartialEq, Eq)]
pub struct TrustAnchorRef(String);

/// The longest trust anchor reference, in bytes: a copy of the service's
/// `MAX_TRUST_ANCHOR_REF` (the `0005` column's bound).
pub const MAX_TRUST_ANCHOR_REF_BYTES: usize = 2048;

impl fmt::Debug for TrustAnchorRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TrustAnchorRef(..)")
    }
}

impl TrustAnchorRef {
    /// The trust anchor reference of `text`.
    ///
    /// # Errors
    ///
    /// [`ValueError::TrustAnchorRef`] when `text` is empty, longer than
    /// [`MAX_TRUST_ANCHOR_REF_BYTES`], or holds a space or a control
    /// character.
    pub fn parse(text: &str) -> Result<Self, ValueError> {
        if (1..=MAX_TRUST_ANCHOR_REF_BYTES).contains(&text.len())
            && !text.chars().any(|c| c == ' ' || c.is_control())
        {
            Ok(Self(text.to_owned()))
        } else {
            Err(ValueError::TrustAnchorRef)
        }
    }

    /// The reference's text, as given.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A principal's name as its column stores one (S10b-6;
/// `service/migrations/0002_foundation.sql`, the `principal` table): 1 to
/// [`MAX_PRINCIPAL_NAME_BYTES`] bytes (`name <> ''`, `octet_length(name) <=
/// 2048`) and no control character (`name !~ '[[:cntrl:]]'`, U+0000 to
/// U+001F and U+007F to U+009F, which [`char::is_control`] is); spaces and
/// every other character are taken. A principal read's `name`, and the
/// `--name` of `remote principals create` and `update`, checked before any
/// connection. `Debug` prints the type's name only: no message echoes the
/// value.
#[derive(Clone, PartialEq, Eq)]
pub struct PrincipalName(String);

/// The longest principal name, in bytes: the column's bound
/// (`principal_name_octet_length_check`, `0002_foundation.sql`).
pub const MAX_PRINCIPAL_NAME_BYTES: usize = 2048;

impl fmt::Debug for PrincipalName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrincipalName(..)")
    }
}

impl PrincipalName {
    /// The principal name of `text`.
    ///
    /// # Errors
    ///
    /// [`ValueError::PrincipalName`] when `text` is empty, longer than
    /// [`MAX_PRINCIPAL_NAME_BYTES`], or holds a control character.
    pub fn parse(text: &str) -> Result<Self, ValueError> {
        if (1..=MAX_PRINCIPAL_NAME_BYTES).contains(&text.len())
            && !text.chars().any(char::is_control)
        {
            Ok(Self(text.to_owned()))
        } else {
            Err(ValueError::PrincipalName)
        }
    }

    /// The name's text, as given.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A trust keyset's name as its column stores one
/// (`service/migrations/0004_trust_binding_grant.sql`, the `trust_keyset`
/// table): 1 to [`MAX_KEYSET_NAME_BYTES`] bytes (`name <> ''`,
/// `trust_keyset_name_octet_length_check`) and no character that
/// `[[:space:][:cntrl:]]` matches under the `"C"` collation
/// (`trust_keyset_name_no_space_check`): no ASCII space and no character
/// for which [`char::is_control`] holds (the other ASCII whitespace is
/// control too), the service's own test (`has_space`,
/// `service/src/trust/keyset_parent.rs`). Every other character is taken.
/// A keyset read's `name`, and the `--name` of `remote keysets create` and
/// `update`, checked before any connection. `Debug` prints the type's name
/// only: no message echoes the value.
#[derive(Clone, PartialEq, Eq)]
pub struct KeysetName(String);

/// The longest keyset name, in bytes: the column's bound
/// (`trust_keyset_name_octet_length_check`, `0004_trust_binding_grant.sql`).
pub const MAX_KEYSET_NAME_BYTES: usize = 2048;

impl fmt::Debug for KeysetName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeysetName(..)")
    }
}

impl KeysetName {
    /// The keyset name of `text`.
    ///
    /// # Errors
    ///
    /// [`ValueError::KeysetName`] when `text` is empty, longer than
    /// [`MAX_KEYSET_NAME_BYTES`], or holds a space or a control character.
    pub fn parse(text: &str) -> Result<Self, ValueError> {
        if (1..=MAX_KEYSET_NAME_BYTES).contains(&text.len())
            && !text.chars().any(|c| c == ' ' || c.is_control())
        {
            Ok(Self(text.to_owned()))
        } else {
            Err(ValueError::KeysetName)
        }
    }

    /// The name's text, as given.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `--signing-key-reference` of `remote issuer-keys enroll`: the issuer
/// key's `"signing_key_reference"`, the name of its private key's file in
/// the service's key directory, as the service takes one
/// (`is_plain_file_name`, `service/src/signer.rs`): 1 to
/// [`MAX_KEY_REFERENCE_BYTES`] bytes, neither `.` nor `..`, with no `/`,
/// `\` or NUL. Every other character is taken. Checked before any
/// connection. `Debug` prints the type's name only: no message echoes the
/// value.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyReference(String);

/// The longest key reference, in bytes: the service's bound
/// (`MAX_REFERENCE_BYTES`, `service/src/signer.rs`).
pub const MAX_KEY_REFERENCE_BYTES: usize = 255;

impl fmt::Debug for KeyReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyReference(..)")
    }
}

impl KeyReference {
    /// The key reference of `text`.
    ///
    /// # Errors
    ///
    /// [`ValueError::KeyReference`] when `text` is empty, longer than
    /// [`MAX_KEY_REFERENCE_BYTES`], `.` or `..`, or holds a `/`, a `\` or a
    /// NUL.
    pub fn parse(text: &str) -> Result<Self, ValueError> {
        if (1..=MAX_KEY_REFERENCE_BYTES).contains(&text.len())
            && text != "."
            && text != ".."
            && !text.bytes().any(|byte| matches!(byte, b'/' | b'\\' | 0))
        {
            Ok(Self(text.to_owned()))
        } else {
            Err(ValueError::KeyReference)
        }
    }

    /// The reference's text, as given.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `--algorithm` of `remote issuer-keys enroll`: one of the two signature
/// algorithms the service enrolls an issuer key under
/// (`service/src/admin_http/issuer_keys.rs`), exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssuerAlgorithm {
    /// `ES256`: ECDSA on P-256 with SHA-256.
    Es256,
    /// `ES384`: ECDSA on P-384 with SHA-384.
    Es384,
}

impl IssuerAlgorithm {
    /// The two algorithms, in the service's order.
    pub const ALL: [Self; 2] = [Self::Es256, Self::Es384];

    /// The algorithm named `text` exactly, else `None`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|algorithm| algorithm.as_str() == text)
    }

    /// The name the service takes and stores.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
        }
    }
}

/// `--request-digest`: a pending operation's `request_digest`, canonical
/// unpadded base64url of 32 bytes (public-api OQ-API-14): 43 characters
/// of `A-Z`, `a-z`, `0-9`, `-` and `_`, the last one's two low bits zero
/// (one of `AEIMQUYcgkosw048`), so it is the only text of its 32 bytes.
/// Compared byte for byte, and sent as given: nothing in it needs an
/// escape.
#[derive(Clone, PartialEq, Eq)]
pub struct RequestDigest(String);

/// The length of an unpadded base64url SHA-256 digest.
pub(crate) const DIGEST_TEXT_BYTES: usize = 43;

/// The last characters of a canonical [`DIGEST_TEXT_BYTES`] text: those
/// whose two low bits, past the 256 bits, are zero.
const DIGEST_LAST: &[u8] = b"AEIMQUYcgkosw048";

impl fmt::Debug for RequestDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RequestDigest(..)")
    }
}

impl RequestDigest {
    /// The digest of `text`.
    ///
    /// # Errors
    ///
    /// [`ValueError::RequestDigest`] when `text` is not canonical unpadded
    /// base64url of 32 bytes.
    pub fn parse(text: &str) -> Result<Self, ValueError> {
        let bytes = text.as_bytes();
        let valid = bytes.len() == DIGEST_TEXT_BYTES
            && bytes
                .iter()
                .all(|byte| matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
            && bytes.last().is_some_and(|last| DIGEST_LAST.contains(last));
        if valid {
            Ok(Self(text.to_owned()))
        } else {
            Err(ValueError::RequestDigest)
        }
    }

    /// The digest's text, as given.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `--expected-revision`: a revision, an integer from 0 to 2^63 - 1, given
/// in its shortest decimal form (no sign, no leading zero).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedRevision(i64);

impl fmt::Debug for ExpectedRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExpectedRevision(..)")
    }
}

impl ExpectedRevision {
    /// The revision of `text`.
    ///
    /// # Errors
    ///
    /// [`ValueError::ExpectedRevision`] when `text` is not such an
    /// integer.
    pub fn parse(text: &str) -> Result<Self, ValueError> {
        let shortest = match text.as_bytes() {
            [b'0'] => true,
            [b'1'..=b'9', rest @ ..] => rest.iter().all(u8::is_ascii_digit),
            _ => false,
        };
        text.parse()
            .ok()
            .filter(|_| shortest)
            .map(Self)
            .ok_or(ValueError::ExpectedRevision)
    }

    /// The revision.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }

    /// The revision a write applied at this expected revision leaves: one
    /// more (the service writes the row at it and advances it by one), or
    /// `None` for 2^63 - 1, which has no successor and so cannot have been
    /// applied.
    #[must_use]
    pub const fn successor(self) -> Option<i64> {
        self.0.checked_add(1)
    }

    /// Whether this is the revision of a stored object: at least 1, as a
    /// stored trust source or keyset version starts at revision 1. An
    /// update, enable or disable targets a stored object; only a create's
    /// operation records expected revision 0.
    #[must_use]
    pub const fn is_stored(self) -> bool {
        self.0 >= 1
    }
}

/// `--purpose` of `remote egress-allowlist create` (S9b PR 4b): one of the
/// service's three stored names of an egress allowlist entry's purpose
/// (`EgressPurpose`, `service/src/persistence/registry`), exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EgressPurpose {
    /// `oidc_discovery`.
    OidcDiscovery,
    /// `jwks`.
    Jwks,
    /// `token_review`.
    TokenReview,
}

impl EgressPurpose {
    /// The three purposes, in the service's order.
    pub const ALL: [Self; 3] = [Self::OidcDiscovery, Self::Jwks, Self::TokenReview];

    /// The purpose named `text` exactly, else `None`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|purpose| purpose.as_str() == text)
    }

    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OidcDiscovery => "oidc_discovery",
            Self::Jwks => "jwks",
            Self::TokenReview => "token_review",
        }
    }
}

/// `--role` of `remote operator-roles create` (S9b PR 5b): one of the
/// service's five stored role names (`AdminRole`,
/// `service/src/persistence/registry/model.rs`), exactly. Which scope a
/// role takes is the service's to check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OperatorRole {
    /// `security_admin`.
    SecurityAdmin,
    /// `trust_admin`.
    TrustAdmin,
    /// `client_admin`.
    ClientAdmin,
    /// `provider_admin`.
    ProviderAdmin,
    /// `auditor`.
    Auditor,
}

impl OperatorRole {
    /// The five roles, in the service's order.
    pub const ALL: [Self; 5] = [
        Self::SecurityAdmin,
        Self::TrustAdmin,
        Self::ClientAdmin,
        Self::ProviderAdmin,
        Self::Auditor,
    ];

    /// The stored names of [`Self::ALL`], in its order: the one list of
    /// them, which a role binding read's `role` is checked against too
    /// (S9b PR 5c).
    pub const NAMES: [&'static str; 5] = {
        let mut names = [""; 5];
        let mut at = 0;
        while at < names.len() {
            names[at] = Self::ALL[at].as_str();
            at += 1;
        }
        names
    };

    /// The role named `text` exactly, else `None`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.as_str() == text)
    }

    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SecurityAdmin => "security_admin",
            Self::TrustAdmin => "trust_admin",
            Self::ClientAdmin => "client_admin",
            Self::ProviderAdmin => "provider_admin",
            Self::Auditor => "auditor",
        }
    }
}

/// Whether `text` is a DNS name: 1 to 253 bytes of labels joined by dots,
/// each 1 to 63 ASCII letters, digits or hyphens, not beginning or ending
/// with a hyphen, the last not all digits and not `0x` or `0X` with only hex
/// digits after it (so that a malformed IPv4 address, or one in the hex form
/// the TLS library reads as a number, is not taken for a name); no trailing dot, no underscore.
fn is_dns_name(text: &str) -> bool {
    if text.is_empty() || text.len() > MAX_DNS_NAME_BYTES {
        return false;
    }
    let labels_valid = text.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= MAX_DNS_LABEL_BYTES
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
            && bytes.first() != Some(&b'-')
            && bytes.last() != Some(&b'-')
    });
    labels_valid
        && text.rsplit('.').next().is_some_and(|last| {
            let hex_number = last
                .strip_prefix("0x")
                .or_else(|| last.strip_prefix("0X"))
                .is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_hexdigit()));
            !last.bytes().all(|byte| byte.is_ascii_digit()) && !hex_number
        })
}

/// A port, 1 to 65535 in its shortest decimal form: no sign, no leading
/// zero, no whitespace.
fn parse_port(text: &str) -> Option<u16> {
    match text.as_bytes() {
        [b'1'..=b'9', rest @ ..] if rest.len() <= 4 && rest.iter().all(u8::is_ascii_digit) => {
            text.parse().ok()
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Mutants: the bracket branch dropped (an IPv6 endpoint refused);
    // `rsplit_once` replaced by `split_once`. (The colon check of an
    // unbracketed host is equivalent: the host check refuses a colon anyway.)
    #[test]
    fn an_endpoint_is_host_colon_port() {
        let cases: [(&str, Host, u16); 9] = [
            (
                "admin.example:8443",
                Host::Dns("admin.example".into()),
                8443,
            ),
            ("localhost:1", Host::Dns("localhost".into()), 1),
            (
                "Admin-1.Example.COM:65535",
                Host::Dns("Admin-1.Example.COM".into()),
                65535,
            ),
            ("127.0.0.1:443", Host::Ipv4(Ipv4Addr::LOCALHOST), 443),
            ("[::1]:443", Host::Ipv6(Ipv6Addr::LOCALHOST), 443),
            (
                "[2001:db8::7]:8443",
                Host::Ipv6("2001:db8::7".parse().unwrap()),
                8443,
            ),
            (
                "[::ffff:192.0.2.1]:443",
                Host::Ipv6("::ffff:192.0.2.1".parse().unwrap()),
                443,
            ),
            ("a:443", Host::Dns("a".into()), 443),
            (
                "xn--bcher-kva.example:443",
                Host::Dns("xn--bcher-kva.example".into()),
                443,
            ),
        ];
        for (text, host, port) in cases {
            let endpoint = Endpoint::parse(text).unwrap_or_else(|err| panic!("{text}: {err}"));
            assert_eq!(endpoint.host(), &host, "{text}");
            assert_eq!(endpoint.port(), port, "{text}");
        }
    }

    // Mutants: the IPv6 parse inside the brackets replaced by any text;
    // `is_dns_name` returning true; each of its label checks dropped.
    #[test]
    fn a_host_that_is_no_name_or_address_is_refused() {
        let long_label = format!("{}.example:443", "a".repeat(64));
        let long_name = format!("{}a:443", "a.".repeat(127));
        // 254 bytes: one over.
        let too_long_name = format!("{}aa:443", "a.".repeat(126));
        for text in [
            "",
            ":443",
            "admin.example",
            // IPv6 without brackets, or not closed, or with a zone.
            "::1:443",
            "::1",
            "2001:db8::7:8443",
            "[::1:443",
            "[::1]443",
            "[::1]",
            "[fe80::1%eth0]:443",
            "[]:443",
            "[127.0.0.1]:443",
            "[admin.example]:443",
            // Names that are not DNS names.
            "admin..example:443",
            ".admin.example:443",
            "admin.example.:443",
            "-admin.example:443",
            "admin-.example:443",
            "admin_1.example:443",
            "admin example:443",
            "admin.example/x:443",
            "admin@example:443",
            "user:pass@admin.example:443",
            "https://admin.example:443",
            "\u{e9}t\u{e9}.example:443",
            long_label.as_str(),
            long_name.as_str(),
            too_long_name.as_str(),
            // A last label the TLS library reads as an IPv4 number.
            "admin.0xab:443",
            "0x1f:443",
            "h.0X:443",
            // Malformed IPv4, refused as names: the last label is all
            // digits.
            "127.0.0.256:443",
            "127.1:443",
            "0127.0.0.1:443",
            "1.2.3.4.5:443",
        ] {
            assert_eq!(Endpoint::parse(text), Err(ValueError::Endpoint), "{text:?}");
        }
        // 63 bytes a label, 253 bytes a name: the longest taken (a last label
        // that only starts like a hex number is a name).
        assert!(Endpoint::parse("h.0xg:443").is_ok());
        assert!(Endpoint::parse("h.x0:443").is_ok());
        let label = format!("{}.example:443", "a".repeat(63));
        assert!(Endpoint::parse(&label).is_ok());
        let name = format!("{}a:443", "a.".repeat(126));
        assert_eq!(name.len() - 4, 253);
        assert!(Endpoint::parse(&name).is_ok());
    }

    // Mutants: the port's lower bound (0 taken), its leading-zero rule and
    // its digit check. (The length bound `<= 4` is equivalent: `parse::<u16>`
    // refuses a longer value anyway.)
    #[test]
    fn the_port_is_1_to_65535_in_its_shortest_form() {
        for (text, port) in [("h:1", 1), ("h:80", 80), ("h:65535", 65535), ("[::1]:9", 9)] {
            assert_eq!(Endpoint::parse(text).map(|e| e.port()), Ok(port), "{text}");
        }
        for text in [
            "h:",
            "h:0",
            "h:00",
            "h:080",
            "h:65536",
            "h:99999",
            "h:100000",
            "h:-1",
            "h:+1",
            "h: 1",
            "h:1 ",
            "h:1a",
            "h:0x10",
            "[::1]:0",
            "[::1]:65536",
            "h:18446744073709551617",
        ] {
            assert_eq!(Endpoint::parse(text), Err(ValueError::Port), "{text:?}");
        }
    }

    // Mutants: the IP branch removed (an address refused); the DNS check
    // replaced by `true`; `of_host` mapping IPv6 to another address.
    #[test]
    fn a_server_name_is_a_dns_name_or_an_ip_address() {
        assert_eq!(
            ServerName::parse("admin.example"),
            Ok(ServerName::Dns("admin.example".into()))
        );
        assert_eq!(
            ServerName::parse("192.0.2.1"),
            Ok(ServerName::Ip("192.0.2.1".parse().unwrap()))
        );
        assert_eq!(
            ServerName::parse("2001:db8::7"),
            Ok(ServerName::Ip("2001:db8::7".parse().unwrap()))
        );
        for text in [
            "",
            "[::1]",
            "admin.example:443",
            "admin..example",
            "admin_x.example",
            "1.2.3.256",
            "fe80::1%eth0",
            "admin.example.",
        ] {
            assert_eq!(
                ServerName::parse(text),
                Err(ValueError::ServerName),
                "{text:?}"
            );
        }
        for (endpoint, name) in [
            ("admin.example:443", ServerName::Dns("admin.example".into())),
            (
                "192.0.2.1:443",
                ServerName::Ip("192.0.2.1".parse().unwrap()),
            ),
            (
                "[2001:db8::7]:443",
                ServerName::Ip("2001:db8::7".parse().unwrap()),
            ),
        ] {
            let endpoint = Endpoint::parse(endpoint).unwrap();
            assert_eq!(ServerName::of_host(endpoint.host()), name);
        }
    }

    // Mutants: the length check, the hyphen positions, the lowercase rule
    // (upper case taken), the hexadecimal rule.
    #[test]
    fn an_instance_id_is_a_lowercase_hyphenated_uuid() {
        for text in [
            "019a9f3c-5b2e-7c41-9d8e-0000000c1001",
            "00000000-0000-0000-0000-000000000000",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            // Any version and variant: never parsed further.
            "019a9f3c-5b2e-1c41-0d8e-0000000c1001",
        ] {
            assert_eq!(InstanceId::parse(text).unwrap().as_str(), text);
        }
        for text in [
            "",
            "019A9F3C-5B2E-7C41-9D8E-0000000C1001",
            "019a9f3c-5b2e-7c41-9d8e-0000000C1001",
            "019a9f3c5b2e7c419d8e0000000c1001",
            "{019a9f3c-5b2e-7c41-9d8e-0000000c1001}",
            "urn:uuid:019a9f3c-5b2e-7c41-9d8e-0000000c1001",
            "019a9f3c-5b2e-7c41-9d8e-0000000c100",
            "019a9f3c-5b2e-7c41-9d8e-0000000c10011",
            "019a9f3c-5b2e-7c41-9d8e0-000000c1001",
            "019a9f3c-5b2e-7c41-9d8e-0000000c100g",
            "019a9f3c_5b2e_7c41_9d8e_0000000c1001",
            " 019a9f3c-5b2e-7c41-9d8e-0000000c1001",
            "019a9f3c-5b2e-7c41-9d8e-0000000c1001\n",
            "adm_019a9f3c5b2e7c419d8e0000000c1001",
        ] {
            assert_eq!(
                InstanceId::parse(text),
                Err(ValueError::InstanceId),
                "{text:?}"
            );
        }
    }

    // Mutants: the length bounds off by one (an empty value or 129 bytes
    // taken, 128 refused); each byte class of the allowlist dropped or
    // widened (upper case, `.`, `/`, `%`, `?`, `#`, CR, LF, a space, a
    // non-ASCII letter taken).
    #[test]
    fn a_path_value_is_1_to_128_allowed_bytes() {
        let longest = "a".repeat(128);
        for text in [
            "a",
            "0",
            "_",
            "-",
            "op_019a9f3c5b2e7c419d8e0000000c1001",
            "ten-a_b-0123456789",
            "abcdefghijklmnopqrstuvwxyz",
            longest.as_str(),
        ] {
            assert_eq!(PathValue::parse(text).unwrap().as_str(), text);
        }
        let too_long = "a".repeat(129);
        for text in [
            "",
            too_long.as_str(),
            "A",
            "op_X",
            ".",
            "..",
            "a/b",
            "a%2f",
            "a?b",
            "a#b",
            "a\rb",
            "a\nb",
            "a b",
            "a+b",
            "a=b",
            "a&b",
            "a:b",
            "a\0",
            "caf\u{e9}",
            "a~",
        ] {
            assert_eq!(
                PathValue::parse(text),
                Err(ValueError::PathValue),
                "{text:?}"
            );
        }
    }

    // Mutants: the bound counted in characters, or off by one (an empty
    // name or 2049 bytes taken, 2048 refused); the control check dropped,
    // narrowed to ASCII (U+0085 taken) or widened to whitespace (a space,
    // U+00A0 refused); the value shown by the error or by `Debug`.
    #[test]
    fn a_principal_name_is_1_to_2048_bytes_with_no_control_character() {
        let longest = format!("zq{}", "\u{20ac}".repeat(682));
        assert_eq!((longest.len(), longest.chars().count()), (2048, 684));
        for text in [
            "a",
            "deployer \"A\" \u{e9}",
            "a b\u{a0}c\\d",
            "\u{202e}\u{200b}",
            longest.as_str(),
        ] {
            assert_eq!(PrincipalName::parse(text).unwrap().as_str(), text);
        }
        let over = format!("{longest}a");
        let ascii_over = "a".repeat(MAX_PRINCIPAL_NAME_BYTES + 1);
        for text in [
            "",
            over.as_str(),
            ascii_over.as_str(),
            "a\0",
            "a\tb",
            "a\nb",
            "\u{1b}[0m",
            "a\u{7f}",
            "a\u{85}",
            "a\u{9f}",
        ] {
            assert_eq!(
                PrincipalName::parse(text),
                Err(ValueError::PrincipalName),
                "{text:?}"
            );
        }
        let name = PrincipalName::parse("sentinel_7f3a").unwrap();
        assert_eq!(format!("{name:?}"), "PrincipalName(..)");
        assert_eq!(
            ValueError::PrincipalName.to_string(),
            "not 1 to 2048 bytes with no control character"
        );
    }

    // Mutants: the bound counted in characters, or off by one (an empty
    // name or 2049 bytes taken, 2048 refused); the space or the control
    // check dropped, the control check narrowed to ASCII (U+0085 taken), or
    // the space check widened to Unicode whitespace (U+00A0 refused); the
    // value shown by the error or by `Debug`.
    #[test]
    fn a_keyset_name_is_1_to_2048_bytes_with_no_space_or_control_character() {
        let longest = format!("zq{}", "\u{20ac}".repeat(682));
        assert_eq!((longest.len(), longest.chars().count()), (2048, 684));
        for text in [
            "a",
            "jwks-\"A\"-\u{e9}",
            "a\u{a0}b\\c\u{2003}d",
            "\u{202e}\u{200b}",
            longest.as_str(),
        ] {
            assert_eq!(KeysetName::parse(text).unwrap().as_str(), text);
        }
        let over = format!("{longest}a");
        let ascii_over = "a".repeat(MAX_KEYSET_NAME_BYTES + 1);
        for text in [
            "",
            over.as_str(),
            ascii_over.as_str(),
            "a b",
            " ",
            "a\0",
            "a\tb",
            "a\nb",
            "a\u{b}b",
            "a\u{c}b",
            "a\rb",
            "\u{1b}[0m",
            "a\u{7f}",
            "a\u{85}",
            "a\u{9f}",
        ] {
            assert_eq!(
                KeysetName::parse(text),
                Err(ValueError::KeysetName),
                "{text:?}"
            );
        }
        let name = KeysetName::parse("sentinel_7f3a").unwrap();
        assert_eq!(format!("{name:?}"), "KeysetName(..)");
        assert_eq!(
            ValueError::KeysetName.to_string(),
            "not 1 to 2048 bytes with no space and no control character"
        );
    }

    // Mutants: the bound counted in characters, or off by one (an empty
    // reference or 256 bytes taken, 255 refused); `.`, `..`, `/`, `\` or
    // NUL taken; a dot, a space or a control character refused; the value
    // shown by the error or by `Debug`; an algorithm matched in another
    // case or by prefix.
    #[test]
    fn a_key_reference_is_a_plain_file_name_and_an_algorithm_exact() {
        let longest = format!("kkk{}", "\u{20ac}".repeat(84));
        assert_eq!(longest.len(), MAX_KEY_REFERENCE_BYTES);
        for text in [
            "a",
            "issuer.pem",
            "...",
            ".hidden",
            "a b\tc",
            "\u{e9}\u{202e}",
            longest.as_str(),
        ] {
            assert_eq!(KeyReference::parse(text).unwrap().as_str(), text);
        }
        let over = format!("{longest}a");
        for text in ["", ".", "..", "a/b", "/a", "a\\b", "a\0", over.as_str()] {
            assert_eq!(
                KeyReference::parse(text),
                Err(ValueError::KeyReference),
                "{text:?}"
            );
        }
        let reference = KeyReference::parse("sentinel_7f3a").unwrap();
        assert_eq!(format!("{reference:?}"), "KeyReference(..)");
        assert_eq!(
            ValueError::KeyReference.to_string(),
            "not a plain file name: 1 to 255 bytes, neither . nor .., and no /, \\ or NUL"
        );

        for algorithm in IssuerAlgorithm::ALL {
            assert_eq!(IssuerAlgorithm::parse(algorithm.as_str()), Some(algorithm));
        }
        assert_eq!(IssuerAlgorithm::Es256.as_str(), "ES256");
        assert_eq!(IssuerAlgorithm::Es384.as_str(), "ES384");
        for text in ["", "es256", "ES25", "ES2560", "ES512", "EdDSA", " ES256"] {
            assert_eq!(IssuerAlgorithm::parse(text), None, "{text:?}");
        }
    }

    // Mutant: a `Debug` that prints the value (a derived one).
    #[test]
    fn no_value_is_shown() {
        let endpoint = Endpoint::parse("sentinel-7f3a.example:8443").unwrap();
        let v6 = Endpoint::parse("[2001:db8::7f3a]:8443").unwrap();
        let name = ServerName::parse("sentinel-7f3a.example").unwrap();
        let address = ServerName::parse("2001:db8::7f3a").unwrap();
        let instance = InstanceId::parse("7f3a7f3a-5b2e-7c41-9d8e-0000000c1001").unwrap();
        let value = PathValue::parse("sentinel_7f3a").unwrap();
        let shown = [
            format!("{value:?}"),
            format!("{value:#?}"),
            format!("{endpoint:?}"),
            format!("{endpoint:#?}"),
            format!("{v6:?}"),
            format!("{:?}", endpoint.host()),
            format!("{:?}", v6.host()),
            format!("{name:?}"),
            format!("{address:#?}"),
            format!("{instance:?}"),
            format!("{instance:#?}"),
        ];
        for text in &shown {
            for needle in ["7f3a", "sentinel", "8443", "2001"] {
                assert!(!text.contains(needle), "{text}");
            }
        }
        assert_eq!(shown[0], "PathValue(..)");
        assert_eq!(shown[2], "Endpoint(..)");
        assert_eq!(shown[5], "Host(..)");
        assert_eq!(shown[7], "ServerName(..)");
        assert_eq!(shown[9], "InstanceId(..)");
        for error in [
            ValueError::Endpoint,
            ValueError::Port,
            ValueError::ServerName,
            ValueError::InstanceId,
            ValueError::PathValue,
        ] {
            assert!(!error.to_string().is_empty());
        }
    }

    #[test]
    fn the_default_waits_are_the_rulings() {
        assert_eq!(DEFAULT_TOTAL_WAIT, Duration::from_secs(300));
        assert_eq!(READ_IDLE_WAIT, Duration::from_secs(60));
        assert_eq!(READ_REQUEST_DEADLINE, Duration::from_secs(50));
        assert_eq!(MIN_READ_WAIT, Duration::from_secs(51));
        assert_eq!(MAX_WAIT, Duration::from_secs(1_000_000_000));
        assert!(MIN_READ_WAIT <= READ_IDLE_WAIT && READ_IDLE_WAIT <= DEFAULT_TOTAL_WAIT);
        assert!(DEFAULT_TOTAL_WAIT <= MAX_WAIT);
    }
}
