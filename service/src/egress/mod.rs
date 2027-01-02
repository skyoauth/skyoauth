//! The outbound request of the egress fetcher (M2 WP7; tasks T11.2): one
//! bounded HTTPS `GET`, to an address the policy of `address.rs` permits.
//!
//! Nothing here chooses where a request goes. A caller passes only a URL
//! that equals an enabled egress allowlist entry (identity-registry IR-152).
//!
//! - **Address.** The host's name is resolved once. A request is refused if
//!   any address of the answer is not permitted, and connects to one of
//!   those checked, so a second answer for the name changes nothing. The
//!   server's certificate must be for the URL's host.
//! - **No way around.** No redirect is followed and no proxy is used.
//! - **Bounds.** [`DEADLINE`] for the whole request, a response head of at
//!   most [`MAX_HEAD_BYTES`] and a body of at most [`MAX_BODY_BYTES`].
//! - **Resolutions.** At most [`MAX_RESOLUTIONS`] names are being resolved
//!   at once in the process. The system's lookup cannot be cancelled, so one
//!   counts until it returns, its request given up on or not; a request over
//!   the bound finds its name not resolved.

use std::{
    fmt,
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, LazyLock},
    time::Duration,
};

use axum::{
    body::Body,
    http::{
        Request, StatusCode,
        header::{ACCEPT, CACHE_CONTROL, HOST, HeaderMap, USER_AGENT},
    },
};
use hyper::{
    body::{Body as _, Incoming},
    client::conn::http1,
};
use hyper_util::rt::TokioIo;
use tokio::{net::TcpStream, sync::Semaphore, task::JoinSet, time::timeout};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName},
};
use url::{Host, Position, Url};

mod address;
mod config;

pub use address::{InvalidNetwork, PrivateNetworks};
pub use config::{CA_FILE_VAR, EgressConfigError, PRIVATE_NETWORKS_VAR};

/// The longest a request takes, from the name's resolution to the body's
/// last byte.
pub const DEADLINE: Duration = Duration::from_secs(5);
/// The longest one address is waited for before the next is tried.
const CONNECT_DEADLINE: Duration = Duration::from_secs(2);
/// The largest response head.
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// The largest response body.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// The most names being resolved at once.
pub const MAX_RESOLUTIONS: usize = 16;

static RESOLUTIONS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_RESOLUTIONS)));

/// What a request answered with 200 brought.
#[derive(Debug)]
pub struct Fetched {
    pub body: Vec<u8>,
    /// How long the response's `Cache-Control` lets it be kept: `None` when
    /// it says nothing of it, zero for `no-cache`, `no-store` and
    /// `max-age=0`, and otherwise `max-age`, at most [`LONGEST_MAX_AGE`].
    pub max_age: Option<Duration>,
}

/// The longest [`Fetched::max_age`], so that a caller can add it to a time.
pub const LONGEST_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Why a request brought nothing.
#[derive(Debug, PartialEq, Eq)]
pub enum EgressError {
    /// Not an `https` URL with a host and no user information.
    Url,
    /// An address of the host is not permitted.
    Address,
    /// The host's name was not resolved.
    Resolve,
    /// No address of the host took a connection.
    Connect,
    /// The TLS handshake failed, the certificate's checks included.
    Tls,
    /// The HTTP exchange failed, a response cut short included.
    Http,
    /// The request passed [`DEADLINE`].
    Deadline,
    /// The answer was not 200; a redirect is one such.
    Status(StatusCode),
    /// The head is longer than [`MAX_HEAD_BYTES`], or the body than
    /// [`MAX_BODY_BYTES`].
    TooLarge,
}

impl EgressError {
    /// Whether the destination did not answer (errors-retry ERR-024: a
    /// transport error, a time-out, or a 5xx or 429 reply), rather than gave
    /// an answer that is refused or cannot be used.
    pub fn unanswered(&self) -> bool {
        match self {
            Self::Resolve | Self::Connect | Self::Tls | Self::Http | Self::Deadline => true,
            Self::Status(status) => {
                status.is_server_error() || *status == StatusCode::TOO_MANY_REQUESTS
            }
            Self::Url | Self::Address | Self::TooLarge => false,
        }
    }
}

impl fmt::Display for EgressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Url => f.write_str("the destination is not an https URL"),
            Self::Address => f.write_str("the destination has an address that is not permitted"),
            Self::Resolve => f.write_str("the destination's name was not resolved"),
            Self::Connect => f.write_str("the destination took no connection"),
            Self::Tls => f.write_str("the TLS handshake with the destination failed"),
            Self::Http => f.write_str("the HTTP exchange with the destination failed"),
            Self::Deadline => f.write_str("the destination did not answer in time"),
            Self::Status(status) => write!(f, "the destination answered {}", status.as_u16()),
            Self::TooLarge => f.write_str("the destination's answer is too long"),
        }
    }
}

impl std::error::Error for EgressError {}

/// Makes outbound requests.
#[derive(Clone)]
pub struct Egress {
    tls: TlsConnector,
    private: PrivateNetworks,
}

impl fmt::Debug for Egress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Egress").finish_non_exhaustive()
    }
}

impl Egress {
    /// Requests to servers whose certificates `roots` vouch for, at public
    /// addresses and those of `private`.
    pub fn new(roots: RootCertStore, private: PrivateNetworks) -> Self {
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("the aws-lc-rs provider supports the default protocol versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            tls: TlsConnector::from(Arc::new(config)),
            private,
        }
    }

    /// The answer of `GET url`.
    ///
    /// # Errors
    ///
    /// [`EgressError`]; nothing is sent to an address that is not permitted.
    pub async fn get(&self, url: &str) -> Result<Fetched, EgressError> {
        timeout(DEADLINE, self.request(url))
            .await
            .map_err(|_| EgressError::Deadline)?
    }

    async fn request(&self, url: &str) -> Result<Fetched, EgressError> {
        let url = Url::parse(url).map_err(|_| EgressError::Url)?;
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return Err(EgressError::Url);
        }
        let port = url.port_or_known_default().ok_or(EgressError::Url)?;
        let (addresses, name) = match url.host().ok_or(EgressError::Url)? {
            Host::Ipv4(ip) => (
                vec![SocketAddr::new(ip.into(), port)],
                ServerName::from(IpAddr::from(ip)),
            ),
            Host::Ipv6(ip) => (
                vec![SocketAddr::new(ip.into(), port)],
                ServerName::from(IpAddr::from(ip)),
            ),
            Host::Domain(domain) => {
                let name = ServerName::try_from(domain.to_owned()).map_err(|_| EgressError::Url)?;
                let host = domain.to_owned();
                let addresses = counted(&RESOLUTIONS, async move {
                    let found = tokio::net::lookup_host((host, port)).await?;
                    Ok(found.collect())
                })
                .await?;
                (addresses, name)
            }
        };
        let stream = self.connect(&addresses).await?;
        let stream = self
            .tls
            .connect(name, stream)
            .await
            .map_err(|_| EgressError::Tls)?;
        let (mut sender, connection) = http1::Builder::new()
            .max_buf_size(MAX_HEAD_BYTES)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| EgressError::Http)?;
        // Dropped with this request, which ends the connection.
        let mut driver = JoinSet::new();
        driver.spawn(connection);
        let request = Request::get(&url[Position::BeforePath..Position::AfterQuery])
            .header(HOST, &url[Position::BeforeHost..Position::AfterPort])
            // Discovery documents and JWK Sets (RFC 7517, section 8.5).
            .header(ACCEPT, "application/json, application/jwk-set+json")
            .header(USER_AGENT, "skyoauth")
            .body(Body::empty())
            .map_err(|_| EgressError::Url)?;
        let response = sender.send_request(request).await.map_err(|err| {
            if err.is_parse_too_large() {
                EgressError::TooLarge
            } else {
                EgressError::Http
            }
        })?;
        if response.status() != StatusCode::OK {
            return Err(EgressError::Status(response.status()));
        }
        let max_age = max_age(response.headers());
        let body = bounded(response.into_body()).await?;
        Ok(Fetched { body, max_age })
    }

    /// A connection to one of `addresses`, every one of which is permitted.
    async fn connect(&self, addresses: &[SocketAddr]) -> Result<TcpStream, EgressError> {
        if addresses.is_empty() {
            return Err(EgressError::Resolve);
        }
        if !addresses.iter().all(|to| self.private.permit(to.ip())) {
            return Err(EgressError::Address);
        }
        for address in addresses {
            if let Ok(Ok(stream)) = timeout(CONNECT_DEADLINE, TcpStream::connect(address)).await {
                return Ok(stream);
            }
        }
        Err(EgressError::Connect)
    }
}

/// What `lookup` finds, holding one of `permits` until it returns: it runs in
/// a task of its own, which a caller that stops waiting leaves running.
async fn counted(
    permits: &Arc<Semaphore>,
    lookup: impl Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
) -> Result<Vec<SocketAddr>, EgressError> {
    let permit = Arc::clone(permits)
        .try_acquire_owned()
        .map_err(|_| EgressError::Resolve)?;
    tokio::spawn(async move {
        let found = lookup.await;
        drop(permit);
        found
    })
    .await
    .ok()
    .and_then(Result::ok)
    .ok_or(EgressError::Resolve)
}

/// The bytes of `body`, at most [`MAX_BODY_BYTES`].
async fn bounded(mut body: Incoming) -> Result<Vec<u8>, EgressError> {
    let mut read = Vec::new();
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        if let Ok(data) = frame.map_err(|_| EgressError::Http)?.into_data() {
            if data.len() > MAX_BODY_BYTES - read.len() {
                return Err(EgressError::TooLarge);
            }
            read.extend_from_slice(&data);
        }
    }
    Ok(read)
}

/// [`Fetched::max_age`] of `headers`.
fn max_age(headers: &HeaderMap) -> Option<Duration> {
    let mut shortest: Option<Duration> = None;
    for field in headers.get_all(CACHE_CONTROL) {
        let field = String::from_utf8_lossy(field.as_bytes());
        for directive in directives(&field) {
            let (name, value) = directive.split_once('=').unwrap_or((directive, ""));
            let name = name.trim();
            if name.eq_ignore_ascii_case("no-cache") || name.eq_ignore_ascii_case("no-store") {
                return Some(Duration::ZERO);
            }
            // A quoted value is read; one quote alone is no number.
            let value = value.trim();
            let value = value
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .unwrap_or(value);
            // Digits too many for a number are a long time all the same.
            if name.eq_ignore_ascii_case("max-age")
                && !value.is_empty()
                && value.bytes().all(|byte| byte.is_ascii_digit())
            {
                let age = Duration::from_secs(value.parse().unwrap_or(u64::MAX));
                let age = age.min(LONGEST_MAX_AGE);
                // Of more than one, the shortest (RFC 9111, section 4.2.1).
                shortest = Some(shortest.map_or(age, |other| other.min(age)));
            }
        }
    }
    shortest
}

/// The directives of a `Cache-Control` field: it is split at the commas that
/// are in no quoted string.
fn directives(field: &str) -> impl Iterator<Item = &str> {
    let (mut quoted, mut escaped) = (false, false);
    field.split(move |character| {
        if escaped {
            escaped = false;
        } else if quoted && character == '\\' {
            escaped = true;
        } else if character == '"' {
            quoted = !quoted;
        } else {
            return character == ',' && !quoted;
        }
        false
    })
}

#[cfg(test)]
mod tests;
