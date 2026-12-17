//! Startup validation of the audit sink: a TLS connection and the
//! `close_notify` exchange, sending no event.

use std::{
    fmt,
    future::{Future, poll_fn},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::{Duration, SystemTime},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf},
    net::TcpStream,
    time::{Instant, timeout_at},
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{self, CertificateError, ClientConfig},
};

use super::config::{Name, SinkConfig};

/// The deadline of DNS resolution, connect and handshake together.
pub(super) const CONNECT_DEADLINE: Duration = Duration::from_secs(10);
/// The deadline of the `close_notify` exchange.
pub(super) const CLOSE_DEADLINE: Duration = Duration::from_secs(10);
/// The length of a TLS record header: the content type, the version and
/// the body length.
const RECORD_HEADER_LEN: usize = 5;

/// The step of a connection to the sink that failed. This is all a failure
/// reports: never the text of the underlying `rustls` or I/O error, which
/// can carry names from the certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepKind {
    /// The endpoint's DNS name did not resolve to an address.
    Resolve,
    /// No resolved address accepted a TCP connection.
    Connect,
    /// The TLS handshake failed for a reason other than those below, such
    /// as the connection closing during it.
    Handshake,
    /// The sink's certificate does not chain to a CA of the CA file, or is
    /// otherwise not acceptable.
    CertificateUntrusted,
    /// The sink's certificate does not carry the server name.
    CertificateName,
    /// The sink's certificate is expired or not yet valid.
    CertificateExpired,
    /// The sink broke the TLS protocol.
    Protocol,
    /// The sink sent a TLS alert, for example because it refused the
    /// client certificate.
    PeerAlert,
    /// Sending to the sink failed, our `close_notify` or our half-close
    /// included.
    Write,
    /// The closing exchange did not complete cleanly: the sink closed or
    /// sent data before our `close_notify`, sent data after it, closed the
    /// connection without its own `close_notify`, sent anything after its
    /// `close_notify` (even in the same segment), reset the connection, or
    /// did not close it with a FIN in time after our half-close.
    Drain,
    /// The sink did not answer our `close_notify` with its own in time; a
    /// sink that waits for our FIN before it answers is one, as we
    /// half-close only after its `close_notify`.
    PeerSilent,
    /// DNS resolution, connect and handshake did not finish in time, or
    /// sending our `close_notify` and the half-close stalled past the
    /// deadline of the closing exchange.
    Timeout,
}

impl StepKind {
    /// The kind's name, for logs and alerts: `resolve`, `connect`,
    /// `handshake`, `certificate_untrusted`, `certificate_name`,
    /// `certificate_expired`, `protocol`, `peer_alert`, `write`, `drain`,
    /// `peer_silent` or `timeout`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Resolve => "resolve",
            Self::Connect => "connect",
            Self::Handshake => "handshake",
            Self::CertificateUntrusted => "certificate_untrusted",
            Self::CertificateName => "certificate_name",
            Self::CertificateExpired => "certificate_expired",
            Self::Protocol => "protocol",
            Self::PeerAlert => "peer_alert",
            Self::Write => "write",
            Self::Drain => "drain",
            Self::PeerSilent => "peer_silent",
            Self::Timeout => "timeout",
        }
    }
}

impl fmt::Display for StepKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A failed [`validate()`]: the [`StepKind`] that failed, and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidateError {
    step: StepKind,
}

impl ValidateError {
    /// The step that failed.
    pub fn step(&self) -> StepKind {
        self.step
    }
}

impl fmt::Display for ValidateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "audit sink validation failed at step {}", self.step)
    }
}

impl std::error::Error for ValidateError {}

impl From<StepKind> for ValidateError {
    fn from(step: StepKind) -> Self {
        Self { step }
    }
}

/// Validates the sink: resolves the endpoint, connects and completes the
/// TLS handshake against the CA file's certificates and the server name,
/// within one deadline of 10 seconds, sends no event, then runs the
/// `close_notify` exchange within a second deadline of 10 seconds:
///
/// 1. the sink must not have closed or sent data before our `close_notify`;
/// 2. we send our `close_notify` and flush it, keeping the TCP connection
///    open for writing;
/// 3. the sink answers with its own `close_notify`;
/// 4. only then we half-close the TCP connection (write side), and it must
///    end with the sink's FIN: not a reset, and no byte after the sink's
///    `close_notify`, even one that came in the same segment.
///
/// A sink that cannot complete the exchange fails here, at startup, rather
/// than on its first batch. On success, returns the time of the
/// validation (for the policy row's `audit_sink_validated_at`, S8). A
/// failure leaves the sink not configured (IR-053); the caller alerts.
pub async fn validate(config: &SinkConfig) -> Result<SystemTime, ValidateError> {
    let deadlines = Deadlines {
        connect: CONNECT_DEADLINE,
        close: CLOSE_DEADLINE,
    };
    validate_with(config, Arc::clone(config.client_config()), deadlines).await
}

/// The deadlines of [`validate()`]; tests shorten them, and the forwarder
/// passes its own.
#[derive(Clone, Copy)]
pub(super) struct Deadlines {
    pub(super) connect: Duration,
    pub(super) close: Duration,
}

/// [`validate()`] with the TLS client configuration (tests fix its clock) and
/// the deadlines passed in.
pub(super) async fn validate_with(
    config: &SinkConfig,
    client_config: Arc<ClientConfig>,
    deadlines: Deadlines,
) -> Result<SystemTime, ValidateError> {
    let tls = connect(config, client_config, deadlines.connect).await?;
    close(tls, deadlines.close).await?;
    Ok(SystemTime::now())
}

/// Resolves, connects and completes the handshake, all within `limit`.
/// Each resolved address gets a share of what remains of `limit` (see
/// [`connect_first`]).
pub(super) async fn connect(
    config: &SinkConfig,
    client_config: Arc<ClientConfig>,
    limit: Duration,
) -> Result<TlsStream<RecordStream>, StepKind> {
    let deadline = Instant::now() + limit;
    let steps = async {
        let addresses: Vec<SocketAddr> = match config.host() {
            Name::Ip(ip) => vec![SocketAddr::new(*ip, config.port())],
            Name::Dns(name) => tokio::net::lookup_host((name.as_str(), config.port()))
                .await
                .map_err(|_| StepKind::Resolve)?
                .collect(),
        };
        if addresses.is_empty() {
            return Err(StepKind::Resolve);
        }
        let tcp = connect_first(addresses, deadline, TcpStream::connect)
            .await
            .ok_or(StepKind::Connect)?;
        TlsConnector::from(client_config)
            .connect(config.server_name(), RecordStream::new(tcp))
            .await
            .map_err(|error| handshake_step(&error))
    };
    timeout_at(deadline, steps)
        .await
        .unwrap_or(Err(StepKind::Timeout))
}

/// Connects to the first of `addresses` that accepts, trying them in
/// order, one at a time, with `connect`; `None` when none does. A failed
/// address moves on to the next.
///
/// Each attempt has a budget: what remains until `deadline` divided by the
/// number of addresses not yet tried, so the last address gets all that
/// remains and an address that never answers (a blackholed route) cannot
/// eat the whole deadline. An attempt over its budget counts as a failed
/// address.
async fn connect_first<T, F, C>(
    addresses: Vec<SocketAddr>,
    deadline: Instant,
    mut connect: C,
) -> Option<T>
where
    C: FnMut(SocketAddr) -> F,
    F: Future<Output = io::Result<T>>,
{
    let count = addresses.len();
    for (tried, address) in addresses.into_iter().enumerate() {
        let budget = attempt_budget(
            deadline.saturating_duration_since(Instant::now()),
            count - tried,
        );
        if let Ok(Ok(stream)) = timeout_at(Instant::now() + budget, connect(address)).await {
            return Some(stream);
        }
    }
    None
}

/// The budget of one connect attempt: `remaining` divided by the number of
/// addresses `left` to try, this one included.
fn attempt_budget(remaining: Duration, left: usize) -> Duration {
    remaining / u32::try_from(left.max(1)).unwrap_or(u32::MAX)
}

/// A TCP stream whose reads never cross a TLS record boundary, so that
/// `rustls` never holds a byte past the record it is processing. `rustls`
/// drops whatever it has buffered past the sink's `close_notify`; read
/// through this, anything the sink sent after its `close_notify` is still
/// in the socket when the closing exchange reads it to the FIN.
pub(super) struct RecordStream {
    tcp: TcpStream,
    /// The bytes of the current record's header read so far.
    header: [u8; RECORD_HEADER_LEN],
    header_len: usize,
    /// The bytes of the current record's body still to read.
    body_left: usize,
}

impl RecordStream {
    fn new(tcp: TcpStream) -> Self {
        Self {
            tcp,
            header: [0; RECORD_HEADER_LEN],
            header_len: 0,
            body_left: 0,
        }
    }

    /// The most the next read may take: the rest of the current record's
    /// header, or of its body.
    fn limit(&self) -> usize {
        match self.body_left {
            0 => RECORD_HEADER_LEN - self.header_len,
            left => left,
        }
    }

    /// Accounts for `bytes`, just read: at most [`RecordStream::limit`].
    fn consumed(&mut self, bytes: &[u8]) {
        if self.body_left > 0 {
            self.body_left -= bytes.len();
            return;
        }
        self.header[self.header_len..self.header_len + bytes.len()].copy_from_slice(bytes);
        self.header_len += bytes.len();
        if self.header_len == RECORD_HEADER_LEN {
            self.header_len = 0;
            self.body_left = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
        }
    }
}

impl AsyncRead for RecordStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let limit = this.limit().min(buf.remaining());
        let read = {
            let mut limited = ReadBuf::new(buf.initialize_unfilled_to(limit));
            ready!(Pin::new(&mut this.tcp).poll_read(cx, &mut limited))?;
            this.consumed(limited.filled());
            limited.filled().len()
        };
        buf.advance(read);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RecordStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().tcp).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_shutdown(cx)
    }
}

/// The `close_notify` exchange (see [`validate()`]), within `limit`.
pub(super) async fn close(
    mut tls: TlsStream<RecordStream>,
    limit: Duration,
) -> Result<(), StepKind> {
    // 1. Anything the sink already sent (data, its close_notify, an alert)
    //    before ours means it is closing or misbehaving.
    if let Some(early) = poll_read_once(&mut tls).await {
        return Err(match early {
            Ok(_) => StepKind::Drain,
            Err(error) => read_step(&error),
        });
    }
    let deadline = Instant::now() + limit;
    // 2. Our close_notify, flushed; the TCP half-close waits for the sink's
    //    close_notify.
    tls.get_mut().1.send_close_notify();
    shutdown_step(timeout_at(deadline, tls.flush()).await.ok())?;
    // 3. The sink's close_notify: a clean TLS end of stream.
    let mut buffer = [0u8; 512];
    match timeout_at(deadline, tls.read(&mut buffer)).await {
        Ok(Ok(0)) => {}
        Ok(Ok(_)) => return Err(StepKind::Drain),
        Ok(Err(error)) => return Err(read_step(&error)),
        Err(_) => return Err(StepKind::PeerSilent),
    }
    // 4. Only now the half-close. The TCP connection then ends with a FIN:
    //    a reset or more data is not a clean close. `RecordStream` left
    //    any byte after the sink's close_notify in the socket.
    let (stream, _) = tls.into_inner();
    let mut tcp = stream.tcp;
    shutdown_step(timeout_at(deadline, tcp.shutdown()).await.ok())?;
    match timeout_at(deadline, tcp.read(&mut buffer)).await {
        Ok(Ok(0)) => Ok(()),
        _ => Err(StepKind::Drain),
    }
}

/// The outcome of sending our `close_notify`, or of the half-close, `None`
/// when the deadline passed: an I/O error is a failed write, the deadline a
/// timeout.
fn shutdown_step(outcome: Option<io::Result<()>>) -> Result<(), StepKind> {
    match outcome {
        Some(Ok(())) => Ok(()),
        Some(Err(_)) => Err(StepKind::Write),
        None => Err(StepKind::Timeout),
    }
}

/// Polls one read without waiting: `None` when nothing has arrived.
pub(super) async fn poll_read_once(tls: &mut TlsStream<RecordStream>) -> Option<io::Result<usize>> {
    let mut byte = [0u8; 1];
    poll_fn(|cx| {
        let mut buffer = ReadBuf::new(&mut byte);
        match Pin::new(&mut *tls).poll_read(cx, &mut buffer) {
            Poll::Pending => Poll::Ready(None),
            Poll::Ready(result) => Poll::Ready(Some(result.map(|()| buffer.filled().len()))),
        }
    })
    .await
}

/// The `rustls` error inside an I/O error from `tokio-rustls`, if any.
fn rustls_error(error: &io::Error) -> Option<&rustls::Error> {
    error.get_ref()?.downcast_ref::<rustls::Error>()
}

/// The step kind of a failed handshake.
fn handshake_step(error: &io::Error) -> StepKind {
    match rustls_error(error) {
        Some(rustls::Error::InvalidCertificate(error)) => match error {
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                StepKind::CertificateName
            }
            CertificateError::Expired
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYet
            | CertificateError::NotValidYetContext { .. } => StepKind::CertificateExpired,
            _ => StepKind::CertificateUntrusted,
        },
        Some(rustls::Error::AlertReceived(_)) => StepKind::PeerAlert,
        Some(_) => StepKind::Protocol,
        None => StepKind::Handshake,
    }
}

/// The step kind of a failed read after the handshake.
pub(super) fn read_step(error: &io::Error) -> StepKind {
    match rustls_error(error) {
        Some(rustls::Error::AlertReceived(_)) => StepKind::PeerAlert,
        Some(_) => StepKind::Protocol,
        None => StepKind::Drain,
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Arc};

    use tokio::net::TcpListener;

    use super::*;
    use crate::audit_sink::{
        CA_FILE_VAR, CLIENT_CERT_FILE_VAR, CLIENT_KEY_FILE_VAR, ENDPOINT_VAR, SERVER_NAME_VAR,
        test_acceptor::{Acceptor, Behaviour, Fixture},
        test_logs::Capture,
    };

    const SHORT: Duration = Duration::from_millis(500);
    const LONG: Duration = Duration::from_secs(10);

    /// A sink configuration for `endpoint`, trusting the fixture's CA
    /// `ca`, with the server name `server_name` and the client certificate
    /// `client` (and its key), if given.
    fn config(
        fixture: &Fixture,
        endpoint: &str,
        ca: &str,
        server_name: Option<&str>,
        client: Option<&str>,
    ) -> SinkConfig {
        let mut files = HashMap::from([("ca.pem".to_owned(), fixture.certificate(ca))]);
        let mut vars = vec![
            (ENDPOINT_VAR, endpoint.to_owned()),
            (CA_FILE_VAR, "ca.pem".to_owned()),
        ];
        if let Some(name) = server_name {
            vars.push((SERVER_NAME_VAR, name.to_owned()));
        }
        if let Some(client) = client {
            files.insert("cert.pem".into(), fixture.certificate(client));
            files.insert("key.pem".into(), fixture.private_key(client));
            vars.push((CLIENT_CERT_FILE_VAR, "cert.pem".to_owned()));
            vars.push((CLIENT_KEY_FILE_VAR, "key.pem".to_owned()));
        }
        SinkConfig::from_lookup_with_files(
            |var| {
                vars.iter()
                    .find(|(name, _)| *name == var)
                    .map(|(_, value)| value.into())
            },
            |path| {
                files
                    .get(path.to_str().unwrap())
                    .map(|pem| pem.clone().into_bytes())
            },
        )
        .unwrap()
        .unwrap()
    }

    /// Validates `config` with the client's clock fixed at the fixture's.
    async fn run(
        fixture: &Fixture,
        config: &SinkConfig,
        connect: Duration,
        close: Duration,
    ) -> Result<SystemTime, ValidateError> {
        let mut client_config = ClientConfig::clone(config.client_config());
        client_config.time_provider = fixture.clock();
        validate_with(
            config,
            Arc::new(client_config),
            Deadlines { connect, close },
        )
        .await
    }

    /// Starts an acceptor with the fixture's `server` certificate and
    /// validates against it on `127.0.0.1`, the server name defaulting to
    /// the IP literal.
    async fn against(
        server: &str,
        behaviour: Behaviour,
        server_name: Option<&str>,
    ) -> (Result<SystemTime, ValidateError>, Acceptor) {
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(&fixture, server, None, behaviour).await;
        let config = config(
            &fixture,
            &acceptor.address.to_string(),
            "server_ca",
            server_name,
            None,
        );
        (run(&fixture, &config, LONG, LONG).await, acceptor)
    }

    fn step(result: Result<SystemTime, ValidateError>) -> StepKind {
        result.expect_err("validation fails").step()
    }

    #[tokio::test]
    async fn a_clean_sink_validates_with_the_close_notify_exchange() {
        let before = SystemTime::now();
        let (result, acceptor) = against("server_localhost", Behaviour::Clean, None).await;
        let validated_at = result.unwrap();
        assert!(validated_at >= before);
        let report = acceptor.report().await;
        assert!(report.handshake);
        assert!(report.client_close_notify);
        assert!(report.client_fin);
        assert!(!report.client_certificate);
    }

    #[tokio::test]
    async fn the_public_validate_uses_the_real_clock_and_deadlines() {
        // The good leaf is valid from 2026 to 2126.
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let config = config(
            &fixture,
            &acceptor.address.to_string(),
            "server_ca",
            None,
            None,
        );
        validate(&config).await.unwrap();
        assert!(acceptor.report().await.client_close_notify);
    }

    #[tokio::test]
    async fn a_dns_name_is_resolved_and_checked() {
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let endpoint = format!("localhost:{}", acceptor.address.port());
        let config = config(&fixture, &endpoint, "server_ca", None, None);
        run(&fixture, &config, LONG, LONG).await.unwrap();
        assert!(acceptor.report().await.client_close_notify);
    }

    #[tokio::test]
    async fn an_ipv6_literal_endpoint_validates() {
        // A host without IPv6 loopback cannot run this test.
        if std::net::TcpListener::bind("[::1]:0").is_err() {
            return;
        }
        let fixture = Fixture::load();
        let acceptor = Acceptor::start_on(
            &fixture,
            "[::1]:0",
            "server_localhost",
            None,
            Behaviour::Clean,
        )
        .await;
        let endpoint = acceptor.address.to_string();
        assert!(endpoint.starts_with("[::1]:"), "{endpoint}");
        let config = config(&fixture, &endpoint, "server_ca", None, None);
        run(&fixture, &config, LONG, LONG).await.unwrap();
        assert!(acceptor.report().await.client_close_notify);
    }

    #[tokio::test]
    async fn a_tls_1_2_only_sink_validates() {
        let (result, acceptor) = against("server_localhost", Behaviour::CleanTls12, None).await;
        result.unwrap();
        let report = acceptor.report().await;
        assert_eq!(report.version, Some(rustls::ProtocolVersion::TLSv1_2));
        // TLS 1.2 has no hybrid post-quantum group: the first classical one.
        assert_eq!(report.kx_group, Some(rustls::NamedGroup::X25519));
        assert!(report.client_close_notify);
    }

    /// The client offers X25519MLKEM768 first and the sink (`rustls`'s
    /// `aws-lc-rs` defaults, which offer it first too with this crate's
    /// `prefer-post-quantum` feature) supports it, so a TLS 1.3 handshake
    /// uses the hybrid group.
    #[tokio::test]
    async fn a_tls_1_3_sink_negotiates_the_hybrid_post_quantum_group() {
        let (result, acceptor) = against("server_localhost", Behaviour::Clean, None).await;
        result.unwrap();
        let report = acceptor.report().await;
        assert_eq!(report.version, Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(report.kx_group, Some(rustls::NamedGroup::X25519MLKEM768));
        assert!(report.client_close_notify);
    }

    /// A sink certificate with a P-521 key validates under the `aws-lc-rs`
    /// provider (the `ring` provider offered no P-521 signature scheme).
    #[tokio::test]
    async fn a_p521_sink_certificate_validates() {
        let (result, acceptor) = against("server_localhost_p521", Behaviour::Clean, None).await;
        result.unwrap();
        assert!(acceptor.report().await.client_close_notify);
    }

    #[tokio::test]
    async fn the_addresses_are_tried_in_order_until_one_accepts() {
        // The refused address is refused by the connector itself, not by a
        // closed port: a port bound and dropped can be bound again by a
        // test running in parallel, and then it accepts.
        let refused: SocketAddr = "192.0.2.1:6514".parse().unwrap();
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (first, second) = (first.local_addr().unwrap(), second.local_addr().unwrap());
        let peer = |stream: Option<TcpStream>| stream.expect("a connection").peer_addr().unwrap();
        let connect = |address: SocketAddr| async move {
            if address == refused {
                Err(io::Error::from(io::ErrorKind::ConnectionRefused))
            } else {
                TcpStream::connect(address).await
            }
        };
        let tcp =
            |addresses: Vec<SocketAddr>| connect_first(addresses, Instant::now() + LONG, connect);
        assert_eq!(peer(tcp(vec![refused, second]).await), second);
        assert_eq!(peer(tcp(vec![refused, refused, first]).await), first);
        assert_eq!(peer(tcp(vec![first, second]).await), first);
        assert!(tcp(vec![refused]).await.is_none());
        assert!(tcp(vec![]).await.is_none());
    }

    /// An address that never answers (a blackholed route, here a connector
    /// that never completes for it) uses its share of the deadline, not
    /// all of it: the next address still connects in time.
    #[tokio::test]
    async fn an_address_that_never_answers_leaves_time_for_the_next() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let working = listener.local_addr().unwrap();
        let blackholed: SocketAddr = "192.0.2.1:6514".parse().unwrap();
        let connect = |address: SocketAddr| async move {
            if address == blackholed {
                std::future::pending::<io::Result<TcpStream>>().await
            } else {
                TcpStream::connect(address).await
            }
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        let stream = timeout_at(
            deadline,
            connect_first(vec![blackholed, working], deadline, connect),
        )
        .await
        .expect("the blackholed address does not take the whole deadline")
        .expect("the working address connects");
        assert_eq!(stream.peer_addr().unwrap(), working);
        // Two blackholed addresses first: each gets a third, then a half
        // of what remains, and the third address still connects.
        let deadline = Instant::now() + Duration::from_secs(3);
        let started = Instant::now();
        let stream = timeout_at(
            deadline,
            connect_first(vec![blackholed, blackholed, working], deadline, connect),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), working);
        assert!(
            started.elapsed() >= Duration::from_secs(2),
            "each blackholed address used its share"
        );
        // Only blackholed addresses: none, within the deadline.
        let deadline = Instant::now() + SHORT;
        assert!(
            timeout_at(
                deadline + SHORT,
                connect_first(vec![blackholed; 3], deadline, connect)
            )
            .await
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn each_attempt_gets_its_share_of_what_remains() {
        let ten = Duration::from_secs(10);
        assert_eq!(attempt_budget(ten, 1), ten);
        assert_eq!(attempt_budget(ten, 2), Duration::from_secs(5));
        assert_eq!(attempt_budget(ten, 4), Duration::from_millis(2500));
        assert_eq!(attempt_budget(ten, 0), ten);
        assert_eq!(attempt_budget(Duration::ZERO, 3), Duration::ZERO);
    }

    #[tokio::test]
    async fn an_ed25519_server_key_validates() {
        let (result, _acceptor) = against("server_localhost_ed25519", Behaviour::Clean, None).await;
        result.unwrap();
    }

    #[tokio::test]
    async fn mutual_tls_presents_the_client_certificate() {
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(
            &fixture,
            "server_localhost",
            Some("client_ca"),
            Behaviour::Clean,
        )
        .await;
        let endpoint = acceptor.address.to_string();
        let config = config(&fixture, &endpoint, "server_ca", None, Some("client_p256"));
        run(&fixture, &config, LONG, LONG).await.unwrap();
        let report = acceptor.report().await;
        assert!(report.client_certificate);
        assert!(report.client_close_notify);
    }

    #[tokio::test]
    async fn a_sink_that_refuses_the_client_is_a_peer_alert() {
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(
            &fixture,
            "server_localhost",
            Some("client_ca"),
            Behaviour::Clean,
        )
        .await;
        let endpoint = acceptor.address.to_string();
        let config = config(&fixture, &endpoint, "server_ca", None, None);
        let result = run(&fixture, &config, LONG, LONG).await;
        assert_eq!(step(result), StepKind::PeerAlert);
    }

    #[tokio::test]
    async fn an_untrusted_ca_is_refused() {
        let (result, _acceptor) = against("server_unrelated_ca", Behaviour::Clean, None).await;
        assert_eq!(step(result), StepKind::CertificateUntrusted);
    }

    #[tokio::test]
    async fn a_certificate_without_the_name_is_refused() {
        let (result, _acceptor) = against("server_wrong_name", Behaviour::Clean, None).await;
        assert_eq!(step(result), StepKind::CertificateName);
        let (result, _acceptor) =
            against("server_localhost", Behaviour::Clean, Some("other.example")).await;
        assert_eq!(step(result), StepKind::CertificateName);
        // A CN is not a name: only the subjectAltName counts.
        let (result, _acceptor) =
            against("server_cn_only", Behaviour::Clean, Some("localhost")).await;
        assert_eq!(step(result), StepKind::CertificateName);
    }

    #[tokio::test]
    async fn an_expired_or_not_yet_valid_certificate_is_refused() {
        let (result, _acceptor) = against("server_expired", Behaviour::Clean, None).await;
        assert_eq!(step(result), StepKind::CertificateExpired);
        let (result, _acceptor) = against("server_not_yet_valid", Behaviour::Clean, None).await;
        assert_eq!(step(result), StepKind::CertificateExpired);
    }

    #[tokio::test]
    async fn a_refused_connection_is_a_connect_failure() {
        let fixture = Fixture::load();
        // A socket bound but never listening refuses connections, and
        // holding it keeps the port from being reused (as a port bound
        // and dropped can be by a test running in parallel).
        let refusing = tokio::net::TcpSocket::new_v4().unwrap();
        refusing.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let endpoint = refusing.local_addr().unwrap().to_string();
        let config = config(&fixture, &endpoint, "server_ca", None, None);
        let result = run(&fixture, &config, LONG, LONG).await;
        assert_eq!(step(result), StepKind::Connect);
        drop(refusing);
    }

    #[tokio::test]
    async fn a_close_during_the_handshake_is_a_handshake_failure() {
        let (result, _acceptor) =
            against("server_localhost", Behaviour::CloseInHandshake, None).await;
        assert_eq!(step(result), StepKind::Handshake);
    }

    #[tokio::test]
    async fn a_stalled_sink_times_out() {
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Stall).await;
        let config = config(
            &fixture,
            &acceptor.address.to_string(),
            "server_ca",
            None,
            None,
        );
        let result = run(&fixture, &config, SHORT, LONG).await;
        assert_eq!(step(result), StepKind::Timeout);
    }

    #[tokio::test]
    async fn a_sink_that_closes_before_our_close_notify_is_a_drain_failure() {
        let (result, _acceptor) = against("server_localhost", Behaviour::CloseEarly, None).await;
        assert_eq!(step(result), StepKind::Drain);
    }

    #[tokio::test]
    async fn a_sink_that_never_answers_our_close_notify_is_silent() {
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(
            &fixture,
            "server_localhost",
            None,
            Behaviour::NeverReplyToClose,
        )
        .await;
        let config = config(
            &fixture,
            &acceptor.address.to_string(),
            "server_ca",
            None,
            None,
        );
        let result = run(&fixture, &config, LONG, SHORT).await;
        assert_eq!(step(result), StepKind::PeerSilent);
    }

    #[tokio::test]
    async fn a_sink_that_never_sends_its_fin_is_a_drain_failure() {
        let fixture = Fixture::load();
        let acceptor =
            Acceptor::start(&fixture, "server_localhost", None, Behaviour::HalfOpen).await;
        let config = config(
            &fixture,
            &acceptor.address.to_string(),
            "server_ca",
            None,
            None,
        );
        // The acceptor holds the connection open for 60 s: without a
        // deadline on the wait for its FIN, this would outlast the bound.
        let result = tokio::time::timeout(LONG, run(&fixture, &config, LONG, SHORT))
            .await
            .expect("the wait for the FIN has a deadline");
        assert_eq!(step(result), StepKind::Drain);
    }

    #[tokio::test]
    async fn data_after_the_sinks_close_notify_is_a_drain_failure() {
        // The bytes come in the same write as the sink's close_notify, so
        // they arrive with it, not as a later read.
        let (result, acceptor) =
            against("server_localhost", Behaviour::DataAfterCloseNotify, None).await;
        assert_eq!(step(result), StepKind::Drain);
        assert!(acceptor.report().await.client_close_notify);
    }

    #[tokio::test]
    async fn a_sink_that_waits_for_our_fin_before_its_close_notify_is_silent() {
        // We half-close only after the sink's close_notify, so a sink that
        // waits for our FIN first never answers.
        let fixture = Fixture::load();
        let acceptor =
            Acceptor::start(&fixture, "server_localhost", None, Behaviour::WaitForFin).await;
        let config = config(
            &fixture,
            &acceptor.address.to_string(),
            "server_ca",
            None,
            None,
        );
        let result = run(&fixture, &config, LONG, SHORT).await;
        assert_eq!(step(result), StepKind::PeerSilent);
    }

    #[tokio::test]
    async fn a_close_without_close_notify_is_a_drain_failure() {
        let (result, acceptor) = against("server_localhost", Behaviour::NoCloseNotify, None).await;
        assert_eq!(step(result), StepKind::Drain);
        assert!(acceptor.report().await.client_close_notify);
    }

    #[tokio::test]
    async fn a_reset_after_close_notify_is_a_drain_failure() {
        let (result, acceptor) =
            against("server_localhost", Behaviour::ResetAfterClose, None).await;
        assert_eq!(step(result), StepKind::Drain);
        assert!(acceptor.report().await.client_close_notify);
    }

    #[tokio::test]
    async fn data_after_our_close_notify_is_a_drain_failure() {
        let (result, acceptor) = against("server_localhost", Behaviour::DataAfterClose, None).await;
        assert_eq!(step(result), StepKind::Drain);
        assert!(acceptor.report().await.client_close_notify);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_name_mismatch_reveals_no_name_of_the_certificate() {
        let fixture = Fixture::load();
        let sentinel = fixture.sentinel();
        // Every target: a dependency's line (rustls's, say) must not
        // carry the certificate's names either.
        let capture = Capture::all_targets();
        tracing::trace!("capture check");
        tracing::trace!(target: "rustls::capture", "dependency capture check");

        let acceptor = Acceptor::start(&fixture, "server_sentinel", None, Behaviour::Clean).await;
        let config = config(
            &fixture,
            &acceptor.address.to_string(),
            "server_ca",
            Some("localhost"),
            None,
        );
        let error = run(&fixture, &config, LONG, LONG).await.unwrap_err();
        assert_eq!(error.step(), StepKind::CertificateName);

        let logs = capture.logs();
        assert!(logs.contains("capture check"), "the capture works");
        assert!(
            logs.contains("dependency capture check"),
            "the capture takes every target"
        );
        for output in [
            error.to_string(),
            format!("{error:?}"),
            error.step().to_string(),
            format!("{:?}", error.step()),
            format!("{config:?}"),
            logs,
        ] {
            assert!(!output.contains(&sentinel), "{output}");
            assert!(!output.contains("localhost"), "{output}");
            assert!(!output.contains("127.0.0.1"), "{output}");
        }
        assert_eq!(
            error.to_string(),
            "audit sink validation failed at step certificate_name"
        );
    }

    #[test]
    fn every_step_kind_has_its_name() {
        let kinds = [
            (StepKind::Resolve, "resolve"),
            (StepKind::Connect, "connect"),
            (StepKind::Handshake, "handshake"),
            (StepKind::CertificateUntrusted, "certificate_untrusted"),
            (StepKind::CertificateName, "certificate_name"),
            (StepKind::CertificateExpired, "certificate_expired"),
            (StepKind::Protocol, "protocol"),
            (StepKind::PeerAlert, "peer_alert"),
            (StepKind::Write, "write"),
            (StepKind::Drain, "drain"),
            (StepKind::PeerSilent, "peer_silent"),
            (StepKind::Timeout, "timeout"),
        ];
        for (kind, name) in kinds {
            assert_eq!(kind.as_str(), name);
            assert_eq!(kind.to_string(), name);
        }
    }

    #[test]
    fn errors_map_to_step_kinds_without_their_text() {
        let wrap = |error: rustls::Error| io::Error::new(io::ErrorKind::InvalidData, error);
        let certificate = |error: CertificateError| wrap(rustls::Error::InvalidCertificate(error));
        assert_eq!(
            handshake_step(&certificate(CertificateError::UnknownIssuer)),
            StepKind::CertificateUntrusted
        );
        assert_eq!(
            handshake_step(&certificate(CertificateError::BadSignature)),
            StepKind::CertificateUntrusted
        );
        assert_eq!(
            handshake_step(&certificate(CertificateError::NotValidForName)),
            StepKind::CertificateName
        );
        assert_eq!(
            handshake_step(&certificate(CertificateError::Expired)),
            StepKind::CertificateExpired
        );
        assert_eq!(
            handshake_step(&certificate(CertificateError::NotValidYet)),
            StepKind::CertificateExpired
        );
        let alert = || {
            wrap(rustls::Error::AlertReceived(
                rustls::AlertDescription::HandshakeFailure,
            ))
        };
        assert_eq!(handshake_step(&alert()), StepKind::PeerAlert);
        assert_eq!(read_step(&alert()), StepKind::PeerAlert);
        let protocol = || wrap(rustls::Error::DecryptError);
        assert_eq!(handshake_step(&protocol()), StepKind::Protocol);
        assert_eq!(read_step(&protocol()), StepKind::Protocol);
        let plain = || io::Error::from(io::ErrorKind::ConnectionReset);
        assert_eq!(handshake_step(&plain()), StepKind::Handshake);
        assert_eq!(read_step(&plain()), StepKind::Drain);
    }

    #[test]
    fn a_failed_close_notify_send_is_a_write_failure() {
        assert_eq!(shutdown_step(Some(Ok(()))), Ok(()));
        let broken = io::Error::from(io::ErrorKind::BrokenPipe);
        assert_eq!(shutdown_step(Some(Err(broken))), Err(StepKind::Write));
        assert_eq!(shutdown_step(None), Err(StepKind::Timeout));
    }
}
