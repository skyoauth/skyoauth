//! The admin listener's entry (S7b-4 of `docs/proposals/s7-admin-listener.md`,
//! 7.5 item 5): [`AdminListener`] reads the listener's configuration
//! through a lookup and builds its TLS, [`AdminListener::bind`] checks the
//! addresses against the HTTP listener's bound ones and binds them, and
//! [`BoundAdminListener::serve`] serves the admin router on them, through
//! the rustls acceptor, until its shutdown future resolves, then drains.
//!
//! `main` calls it, with `std::env::var_os` as the lookup, in three steps
//! around its own: [`AdminListener::from_lookup`] before it connects to the
//! database (so a partial or unreadable configuration refuses the start
//! before any connection), [`AdminListener::bind`] right after the HTTP
//! listener is bound and before the policy mirror writes (so an address in
//! use refuses the start before the mirror writes), and
//! [`BoundAdminListener::serve`] beside the HTTP app, stopped by the same
//! signal. A test or an embedding takes the same three steps with a lookup
//! of its own: nothing here reads the process environment.

use std::{ffi::OsString, fmt, io, net::SocketAddr};

use tokio::net::TcpListener;

use super::AdminState;
use super::config::listener::{ADDR_VAR, AdminListenerConfig, HTTP_ADDR_VAR, ListenerConfigError};
use super::serve::{self, ServeLimits, tls::AdminTls};

/// The INFO line of a start with no admin listener configured.
const NOT_CONFIGURED: &str =
    "no admin listener is configured (SKYOAUTH_ADMIN_ADDR is not set): the admin API is not served";

/// The smallest pool the in-flight cap is derived from without a WARN:
/// the cap is the pool's size less 2, so a smaller pool leaves the rest of
/// the process one connection or none. `main` refuses such a pool before
/// it serves (its `ADMIN_MIN_POOL_SIZE`, the same 3); an embedding that
/// calls [`BoundAdminListener::serve`] is not refused, and is warned.
const MIN_POOL_SIZE: u32 = 3;

/// The WARN line of a serve on a pool below [`MIN_POOL_SIZE`].
const SMALL_POOL: &str = "the admin listener serves on a pool of fewer than 3 connections: its \
     requests in flight are capped at 1, which leaves the rest of the process (the \
     deployment-local socket, the audit sink) one pool connection or none; the server \
     refuses such a pool (SKYOAUTH_DATABASE_MAX_CONNECTIONS)";

/// The admin listener, configured and its TLS built, not bound yet.
///
/// Its configuration is the `SKYOAUTH_ADMIN_*` variables of the note's
/// 2(b) and 7.3: `SKYOAUTH_ADMIN_ADDR`, `SKYOAUTH_ADMIN_TLS_CERT_FILE`,
/// `SKYOAUTH_ADMIN_TLS_KEY_FILE`, `SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE` and
/// `SKYOAUTH_ADMIN_MAX_CONNECTIONS`; the request timeouts are the state's
/// ([`AdminState::with_timeouts`]).
pub struct AdminListener {
    config: AdminListenerConfig,
    tls: AdminTls,
}

impl AdminListener {
    /// Reads the admin listener's configuration through `lookup`, which
    /// maps a variable name to its value (an empty value counts as unset),
    /// reads the files it names, and builds the listener's TLS from them.
    /// It blocks (the system resolver, the files): call it before serving,
    /// or off the runtime's workers.
    ///
    /// `Ok(None)` when no admin listener variable is set: one INFO line
    /// says the admin API is not served, and nothing is to be bound.
    /// Otherwise each notice of the configuration is logged at WARN (a
    /// wildcard address).
    ///
    /// # Errors
    ///
    /// An [`AdminListenerError`] naming the variable at fault, never its
    /// value, a file's name or content: a partial configuration, an
    /// address that does not resolve or resolves to addresses that overlap
    /// each other, a connection limit out of bounds, a file that cannot be
    /// read or parsed, trust anchors that break their rules, or a server
    /// key that does not match its certificate.
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Option<Self>, AdminListenerError> {
        match AdminListenerConfig::from_lookup(lookup)? {
            None => {
                tracing::info!("{NOT_CONFIGURED}");
                Ok(None)
            }
            Some(config) => Self::of(config).map(Some),
        }
    }

    /// The listener of a parsed configuration: its notices logged at WARN,
    /// its TLS built.
    fn of(config: AdminListenerConfig) -> Result<Self, AdminListenerError> {
        for notice in config.notices() {
            tracing::warn!("{notice}");
        }
        let tls = AdminTls::new(&config)?;
        Ok(Self { config, tls })
    }

    /// Checks the configured addresses against the **bound** addresses of
    /// `http_listeners` (their `local_addr`, so an HTTP listener on port 0
    /// is checked as the port it was given; none may overlap an admin
    /// address), then binds each address the configuration resolved to,
    /// exactly those and in their order, none resolved again. Nothing is
    /// logged here: the addresses are logged once served
    /// ([`BoundAdminListener::serve`]). `http_listeners` may be empty (a test or an embedding without the
    /// HTTP app).
    ///
    /// # Errors
    ///
    /// An [`AdminListenerError`] naming `SKYOAUTH_ADMIN_ADDR` when an
    /// address overlaps an HTTP listener's or cannot be bound (in use, say;
    /// the listeners bound before it are closed), or naming `SKYOAUTH_ADDR`
    /// when an HTTP listener's bound address cannot be read.
    pub async fn bind(
        self,
        http_listeners: &[&TcpListener],
    ) -> Result<BoundAdminListener, AdminListenerError> {
        let http_addrs = http_listeners
            .iter()
            .map(|listener| listener.local_addr())
            .collect::<io::Result<Vec<SocketAddr>>>()
            .map_err(|err| AdminListenerError(Problem::HttpListener(err)))?;
        self.config.check_http_listener(&http_addrs)?;
        let mut listeners = Vec::with_capacity(self.config.addrs().len());
        for addr in self.config.addrs() {
            let listener = TcpListener::bind(addr)
                .await
                .map_err(|err| AdminListenerError(Problem::Bind(err)))?;
            listeners.push(listener);
        }
        Ok(BoundAdminListener {
            listeners,
            tls: self.tls,
            limits: self.config.limits(),
        })
    }
}

impl fmt::Debug for AdminListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Neither the key nor the files' content: the addresses only.
        f.debug_struct("AdminListener")
            .field("addrs", &self.config.addrs())
            .finish_non_exhaustive()
    }
}

/// The admin listener, bound: [`BoundAdminListener::serve`] serves it.
pub struct BoundAdminListener {
    listeners: Vec<TcpListener>,
    tls: AdminTls,
    limits: ServeLimits,
}

impl BoundAdminListener {
    /// The bound addresses, one per address configured, in its order (an
    /// address of port 0 with the port it was given).
    ///
    /// # Errors
    ///
    /// The error of a listener's `local_addr`.
    pub fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.listeners.iter().map(TcpListener::local_addr).collect()
    }

    /// Serves the admin router of `state` on every bound address, in one
    /// serve loop (one set of caps), through the rustls acceptor, until
    /// `shutdown` resolves; then it stops accepting, answers the requests
    /// in flight within the drain's grace (10 s, at most the longest
    /// request deadline of `state`'s timeouts), aborts the connections
    /// left, and returns. The requests in flight at once are capped at the
    /// size of `state`'s pool less 2, at least 1 (the note's item 11), so
    /// the rest of the process keeps connections. Each address is logged
    /// at INFO as it starts serving (`admin listener listening`, its
    /// `addr`), as the HTTP listener's is. A pool of fewer than 3
    /// connections, which `main` refuses but an embedding may pass, is
    /// served with a cap of 1 and logged as one WARN line at the start,
    /// with the pool's size and the cap.
    pub async fn serve(self, state: AdminState, shutdown: impl Future<Output = ()>) {
        for listener in &self.listeners {
            if let Ok(addr) = listener.local_addr() {
                tracing::info!(addr = %addr, "admin listener listening");
            }
        }
        let max_connections = state.pool.options().get_max_connections();
        let pool_size = usize::try_from(max_connections).unwrap_or(usize::MAX);
        let requests_in_flight = pool_size.saturating_sub(2).clamp(1, 1_024);
        if max_connections < MIN_POOL_SIZE {
            tracing::warn!(max_connections, requests_in_flight, "{SMALL_POOL}");
        }
        let limits = self
            .limits
            .with_requests_in_flight(requests_in_flight)
            .expect("the cap is within its bounds");
        serve::serve(
            self.listeners,
            self.tls.handshake(),
            state,
            limits,
            shutdown,
        )
        .await;
    }
}

impl fmt::Debug for BoundAdminListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundAdminListener")
            .field("addrs", &self.local_addrs().ok())
            .finish_non_exhaustive()
    }
}

/// Why the admin listener cannot start: the message names the variable at
/// fault ([`AdminListenerError::variable`]), never its value, a file's
/// name or content.
#[derive(Debug)]
pub struct AdminListenerError(Problem);

#[derive(Debug)]
enum Problem {
    /// The configuration, or the addresses' check against the HTTP
    /// listener's.
    Config(ListenerConfigError),
    /// An HTTP listener's bound address cannot be read.
    HttpListener(io::Error),
    /// An address cannot be bound.
    Bind(io::Error),
}

impl AdminListenerError {
    /// The variable at fault.
    #[must_use]
    pub fn variable(&self) -> &'static str {
        match &self.0 {
            Problem::Config(err) => err.variable(),
            Problem::HttpListener(_) => HTTP_ADDR_VAR,
            Problem::Bind(_) => ADDR_VAR,
        }
    }
}

impl From<ListenerConfigError> for AdminListenerError {
    fn from(err: ListenerConfigError) -> Self {
        Self(Problem::Config(err))
    }
}

impl fmt::Display for AdminListenerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Problem::Config(err) => err.fmt(f),
            Problem::HttpListener(err) => write!(
                f,
                "the HTTP listener's bound address ({HTTP_ADDR_VAR}) cannot be read: {err}"
            ),
            Problem::Bind(err) => {
                write!(f, "the admin listener cannot listen on {ADDR_VAR}: {err}")
            }
        }
    }
}

impl std::error::Error for AdminListenerError {}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, path::Path, sync::Arc, time::Duration};

    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;
    use tokio_rustls::{
        TlsConnector,
        rustls::{
            ClientConfig, RootCertStore,
            crypto::aws_lc_rs,
            pki_types::{CertificateDer, ServerName},
        },
    };

    use super::*;
    use crate::audit_sink::test_acceptor::Fixture;
    use crate::audit_sink::{pem_certificates, pem_private_key};
    use crate::operation::SystemClock;

    const CERT_FILE: &str = "cert-file";
    const KEY_FILE: &str = "key-file";
    const ANCHORS_FILE: &str = "anchors-file";
    const BUNDLE_FILE: &str = "bundle-file";

    /// The listener of `addr` (resolved by `resolve`): the
    /// `server_localhost` chain and key, the reference `ops-a` (the client
    /// CA).
    fn listener(
        addr: &str,
        resolve: impl Fn(&str) -> Option<Vec<SocketAddr>>,
    ) -> Result<AdminListener, AdminListenerError> {
        let fixture = Fixture::load();
        let files: HashMap<&str, Vec<u8>> = [
            (
                CERT_FILE,
                (fixture.certificate("server_localhost") + &fixture.certificate("server_ca"))
                    .into_bytes(),
            ),
            (
                KEY_FILE,
                fixture.private_key("server_localhost").into_bytes(),
            ),
            (BUNDLE_FILE, fixture.certificate("client_ca").into_bytes()),
            (
                ANCHORS_FILE,
                format!("{{\"ops-a\":\"{BUNDLE_FILE}\"}}").into_bytes(),
            ),
        ]
        .into_iter()
        .collect();
        let vars: HashMap<&str, OsString> = [
            (ADDR_VAR, OsString::from(addr)),
            ("SKYOAUTH_ADMIN_TLS_CERT_FILE", CERT_FILE.into()),
            ("SKYOAUTH_ADMIN_TLS_KEY_FILE", KEY_FILE.into()),
            ("SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE", ANCHORS_FILE.into()),
        ]
        .into_iter()
        .collect();
        let config = AdminListenerConfig::from_lookup_with(
            |var| vars.get(var).cloned(),
            |file: &Path| files.get(file.to_str()?).cloned(),
            resolve,
        )?
        .expect("a configuration");
        AdminListener::of(config)
    }

    /// Address literals only.
    fn literal(addr: &str) -> Option<Vec<SocketAddr>> {
        addr.parse().ok().map(|addr| vec![addr])
    }

    /// A state on a pool that never connects (port 1), of the default size
    /// (10).
    fn state() -> AdminState {
        state_with_pool_of(10)
    }

    /// A state on a pool of `max_connections` that never connects (port 1).
    fn state_with_pool_of(max_connections: u32) -> AdminState {
        let options = PgConnectOptions::new().host("127.0.0.1").port(1);
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(1))
            .connect_lazy_with(options);
        AdminState::new(pool, Arc::new(SystemClock))
    }

    /// One request over TLS as `client_ed25519` (under `ops-a`), the
    /// answer's status line.
    async fn status_line(addr: SocketAddr) -> String {
        let fixture = Fixture::load();
        let mut roots = RootCertStore::empty();
        let cas: Vec<CertificateDer<'static>> =
            pem_certificates(fixture.certificate("server_ca").as_bytes()).unwrap();
        roots.add_parsable_certificates(cas);
        let chain = pem_certificates(fixture.certificate("client_ed25519").as_bytes()).unwrap();
        let key = pem_private_key(fixture.private_key("client_ed25519").as_bytes()).unwrap();
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_client_auth_cert(chain, key)
                .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut stream = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
            .unwrap();
        stream
            .write_all(
                b"GET /admin/v1/unknown HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer).await;
        let answer = String::from_utf8_lossy(&answer).into_owned();
        answer.lines().next().unwrap_or_default().to_owned()
    }

    /// The entry binds each address the configuration resolved to, exactly
    /// those (two of port 0 here: two listeners, two ports), and serves the
    /// admin router on each through the acceptor; the shutdown ends it.
    #[tokio::test]
    async fn the_entry_binds_every_resolved_address_and_serves_each() {
        let resolve = |addr: &str| match addr {
            "two.internal:0" => Some(vec![
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.1:0".parse().unwrap(),
            ]),
            _ => literal(addr),
        };
        let bound = listener("two.internal:0", resolve)
            .unwrap()
            .bind(&[])
            .await
            .unwrap();
        let addrs = bound.local_addrs().unwrap();
        assert_eq!(addrs.len(), 2, "{addrs:?}");
        assert_ne!(addrs[0], addrs[1]);
        assert!(
            addrs
                .iter()
                .all(|addr| addr.ip().is_loopback() && addr.port() != 0)
        );
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let served = tokio::spawn(bound.serve(state(), async move {
            let _ = stopped.await;
        }));
        for addr in &addrs {
            assert_eq!(status_line(*addr).await, "HTTP/1.1 404 Not Found", "{addr}");
        }
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(30), served)
            .await
            .expect("the drain ends")
            .unwrap();
    }

    /// The HTTP listener's bound address is the one checked: a listener on
    /// port 0 is checked as the port it was given, so an admin address on
    /// that port, the same address or a wildcard, is refused before any
    /// bind, as an overlap naming `SKYOAUTH_ADMIN_ADDR`.
    #[tokio::test]
    async fn the_http_listeners_bound_address_is_checked() {
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = http.local_addr().unwrap().port();
        for addr in [format!("127.0.0.1:{port}"), format!("0.0.0.0:{port}")] {
            let err = listener(&addr, literal)
                .unwrap()
                .bind(&[&http])
                .await
                .unwrap_err();
            assert_eq!(err.variable(), ADDR_VAR, "{addr}");
            assert!(
                matches!(
                    err.0,
                    Problem::Config(ListenerConfigError::HttpListenerAddress)
                ),
                "{addr}: {err:?}"
            );
            let message = err.to_string();
            assert!(message.contains(HTTP_ADDR_VAR), "{message}");
            assert!(!message.contains(&port.to_string()), "{message}");
        }
        // Another port binds.
        let bound = listener("127.0.0.1:0", literal)
            .unwrap()
            .bind(&[&http])
            .await
            .unwrap();
        assert_ne!(bound.local_addrs().unwrap()[0].port(), port);
    }

    /// An address in use is a bind error naming `SKYOAUTH_ADMIN_ADDR`, not
    /// its value.
    #[tokio::test]
    async fn an_address_in_use_names_the_variable() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = taken.local_addr().unwrap();
        let err = listener(&addr.to_string(), literal)
            .unwrap()
            .bind(&[])
            .await
            .unwrap_err();
        assert_eq!(err.variable(), ADDR_VAR);
        assert!(matches!(err.0, Problem::Bind(_)), "{err:?}");
        let message = err.to_string();
        assert!(message.starts_with("the admin listener cannot listen on SKYOAUTH_ADMIN_ADDR"));
        assert!(!message.contains(&addr.port().to_string()), "{message}");
    }

    /// The bind logs nothing; each address is logged `admin listener
    /// listening` once served, as the HTTP listener's `listening` is.
    #[tokio::test]
    async fn an_address_is_logged_listening_once_served_not_at_the_bind() {
        let capture = crate::audit_sink::test_logs::Capture::start();
        let bound = listener("127.0.0.1:0", literal)
            .unwrap()
            .bind(&[])
            .await
            .unwrap();
        let addr = bound.local_addrs().unwrap()[0];
        let logs = capture.logs();
        assert!(!logs.contains("listening"), "{logs}");
        bound.serve(state(), std::future::ready(())).await;
        let logs = capture.logs();
        let lines: Vec<&str> = logs
            .lines()
            .filter(|line| line.contains("admin listener listening"))
            .collect();
        assert_eq!(lines.len(), 1, "{logs}");
        assert!(lines[0].contains(&format!("addr={addr}")), "{logs}");
    }

    /// A pool below 3 connections, which `main` refuses but an embedding
    /// may pass, is served with one WARN line at the start (its size, the
    /// cap of 1, no address or secret); a pool of 3 or more logs no WARN.
    /// Either way the listener still serves after it (an unknown path's
    /// 404, which needs no database) and stops on its shutdown signal.
    /// Mutants killed: the WARN always (the pools of 3 and 10 fail), never
    /// (1 and 2 fail), the threshold at 2 (`< 2`: 2 fails) or at 4 (`< 4`:
    /// 3 fails), and `serve` returning right after the WARN (the probe of
    /// the pools of 1 and 2 fails: nothing listens).
    #[tokio::test]
    async fn a_pool_below_3_is_served_with_one_warn() {
        for (max_connections, warned) in [(1, true), (2, true), (3, false), (10, false)] {
            let capture = crate::audit_sink::test_logs::Capture::start();
            let bound = listener("127.0.0.1:0", literal)
                .unwrap()
                .bind(&[])
                .await
                .unwrap();
            let addr = bound.local_addrs().unwrap()[0];
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let served = tokio::spawn(bound.serve(
                state_with_pool_of(max_connections),
                async move {
                    let _ = stopped.await;
                },
            ));
            assert_eq!(
                status_line(addr).await,
                "HTTP/1.1 404 Not Found",
                "{max_connections}"
            );
            assert!(!served.is_finished(), "{max_connections}");
            stop.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(30), served)
                .await
                .expect("the drain ends")
                .unwrap();
            let logs = capture.logs();
            let lines: Vec<&str> = logs.lines().filter(|line| line.contains("WARN")).collect();
            if warned {
                assert_eq!(lines.len(), 1, "{max_connections}: {logs}");
                assert!(lines[0].contains(SMALL_POOL), "{logs}");
                assert!(
                    lines[0].contains(&format!("max_connections={max_connections}")),
                    "{logs}"
                );
                assert!(lines[0].contains("requests_in_flight=1"), "{logs}");
                assert!(!lines[0].contains(&addr.to_string()), "{logs}");
            } else {
                assert!(lines.is_empty(), "{max_connections}: {logs}");
            }
        }
    }

    /// The serve future is `Send` (`main` spawns it), and the listener's
    /// `Debug` shows no key.
    #[tokio::test]
    async fn the_serve_future_is_send_and_debug_shows_no_key() {
        fn send<T: Send>(_: &T) {}
        let unbound = listener("127.0.0.1:0", literal).unwrap();
        let shown = format!("{unbound:?}");
        assert!(!shown.contains("PRIVATE"), "{shown}");
        assert!(!shown.contains("key"), "{shown}");
        let bound = unbound.bind(&[]).await.unwrap();
        let shown = format!("{bound:?}");
        assert!(shown.starts_with("BoundAdminListener"), "{shown}");
        let serving = bound.serve(state(), std::future::ready(()));
        send(&serving);
        serving.await;
    }
}
