// Without Unix sockets `serve()` refuses to start at once (it needs the
// deployment-local socket), so the steps it would run are unused there.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

use std::{net::SocketAddr, process::ExitCode, time::SystemTime};

#[cfg(unix)]
use std::{
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

#[cfg(unix)]
use skyoauth_service::{
    admin_http::{AdminListener, AdminState, AdminTimeouts},
    finalize::Issuance,
    local_transport::{self, LocalListener, LocalTransport, SOCKET_PATH_VAR},
    operation::SystemClock,
    replay_keys::{REPLAY_KEYS_FILE_VAR, ReplayKeys},
    signer::{KeyRegistration, SigningKey},
};
use skyoauth_service::{
    algorithm_enforcement::{BLOCKED_ALERT, FLAGGED_ALERT},
    algorithm_policy::{AlgorithmPolicy, AlgorithmState, PolicyKey},
    audit_sink::{self, MirroredDigest, SealTask, SinkConfig, SinkTask},
    egress::Egress,
    ids::RandomIds,
    metadata,
    persistence::{
        self, ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR, DatabaseConfig, MIGRATE_URL_VAR, MigrateConfig,
        PgPool, SIGNATURE_ALGORITHMS_VAR,
        registry::{
            self, IdentityKeyCounts, IssuanceBound, PolicyKeyCounts, RegistryError, Status,
            mirror::{
                self, Acknowledgement, ConfiguredAlgorithms, Deployment, MirrorError, MirroredSink,
                SyncOutcome,
            },
        },
    },
    runtime::server_runtime,
    token_route,
};
use tokio::{net::TcpListener, signal, sync::watch};
use tracing_subscriber::EnvFilter;

/// Installs the signal handlers and returns a future that resolves on Ctrl-C
/// (SIGINT) or, on Unix, SIGTERM, the normal stop signal for containers and
/// process supervisors. On Unix both handlers are registered before this
/// returns, so no signal sent afterwards takes the default action or is
/// lost, even before the future is first polled.
fn shutdown_signal() -> std::io::Result<impl Future<Output = ()>> {
    #[cfg(unix)]
    let mut sigterm = signal::unix::signal(signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut sigint = signal::unix::signal(signal::unix::SignalKind::interrupt())?;

    Ok(async move {
        #[cfg(unix)]
        let ctrl_c = async {
            sigint.recv().await;
        };
        #[cfg(not(unix))]
        let ctrl_c = async {
            let _ = signal::ctrl_c().await;
        };
        #[cfg(unix)]
        let terminate = async {
            sigterm.recv().await;
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            () = ctrl_c => {},
            () = terminate => {},
        }
    })
}

const USAGE: &str = "usage: skyoauth-service [migrate]

  (no command)  serve HTTP on $SKYOAUTH_ADDR (default 127.0.0.1:8080), as
                the runtime role of $SKYOAUTH_DATABASE_URL; refuses to start
                unless the schema is migrated and the role passes the start
                checks (it owns nothing and holds the grants file's
                privileges); mirrors $SKYOAUTH_SINGLE_ACTOR_MODE (true
                or false, default false), the audit sink's
                configuration digest and $SKYOAUTH_SIGNATURE_ALGORITHMS
                (key=state pairs, default every key allowed; a widening
                needs the exact value of
                $SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING that a
                refused start prints) into the instance security policy
                row before it listens; with $SKYOAUTH_AUDIT_SINK_ENDPOINT set,
                validates the audit sink in the background and forwards
                the audit events to it (a partial or invalid sink
                configuration alerts and forwards nothing; the server
                still serves); serves the deployment-local bootstrap and
                recovery socket at $SKYOAUTH_LOCAL_SOCKET (an absolute
                path, default /run/skyoauth/local.sock, in a directory
                the deployment creates, owned by the service's user or
                root and writable by no group or other) and refuses to
                start when it cannot; with $SKYOAUTH_ADMIN_ADDR set, serves
                the admin API over TLS with client certificates
                ($SKYOAUTH_ADMIN_TLS_CERT_FILE,
                $SKYOAUTH_ADMIN_TLS_KEY_FILE,
                $SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE, all three required;
                $SKYOAUTH_ADMIN_MAX_CONNECTIONS, default 64) and refuses
                to start when that configuration is partial or invalid or
                the address cannot be listened on; with
                $SKYOAUTH_REPLAY_KEYS_FILE set (an absolute path), reads
                the replay digest keys from that JSON file before it
                connects and refuses to start when the file or a key file
                it names is invalid; bounds the undelivered issuance records
                by $SKYOAUTH_ISSUANCE_MAX_BACKLOG_RECORDS (default 1000000)
                and $SKYOAUTH_ISSUANCE_MAX_BACKLOG_SECONDS (default 86400)
                and refuses to start on a value that is not a number in
                range; with $SKYOAUTH_SIGNING_KEY_DIR set (an
                absolute path), serves the token exchange at
                POST /oauth/token, and requires the issuer URL of
                $SKYOAUTH_ISSUER_URL (https, no query or fragment; the
                tokens' iss), fetches the keys of oidc_discovery trust
                sources from servers whose certificates the CAs of
                $SKYOAUTH_EGRESS_CA_FILE sign (unset: from none), at public
                addresses and those of $SKYOAUTH_EGRESS_PRIVATE_NETWORKS,
                requires the exchange role's
                $SKYOAUTH_DATABASE_EXCHANGE_URL
                ($SKYOAUTH_DATABASE_EXCHANGE_MAX_CONNECTIONS, default 10),
                expects $SKYOAUTH_DATABASE_EXCHANGE_ROLE, when set, to
                insert consumed assertions (set it on every replica),
                loads the active issuer key from that directory and alerts
                when it cannot
  migrate       apply pending database migrations, then exit: with
                $SKYOAUTH_DATABASE_MIGRATE_URL, and then grant the runtime
                role $SKYOAUTH_DATABASE_RUNTIME_ROLE its privileges, and
                $SKYOAUTH_DATABASE_EXCHANGE_ROLE, when set, the exchange
                privileges; without it, with $SKYOAUTH_DATABASE_URL,
                granting nothing";

/// Runs [`run`] on the server runtime ([`server_runtime`], which pins its
/// blocking pool; `docs/proposals/s7-admin-listener.md`, section 2(a)). A
/// runtime whose driver cannot be created is logged and exits 1; a worker
/// thread that cannot be spawned still panics inside tokio (exit 101).
fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    match server_runtime() {
        Ok(runtime) => runtime.block_on(run()),
        Err(err) => {
            tracing::error!("cannot build the tokio runtime: {err}");
            ExitCode::FAILURE
        }
    }
}

/// The command line: serve, migrate or the usage text.
async fn run() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let result = match (args.next().as_deref(), args.next()) {
        (None, _) => serve().await,
        (Some("migrate"), None) => migrate().await,
        (Some("-h" | "--help" | "help"), None) => {
            println!("{USAGE}");
            Ok(())
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!("{err}");
            ExitCode::FAILURE
        }
    }
}

/// Runs the start checks on the runtime URL, then serves HTTP and the
/// deployment-local socket until a stop signal. A refusal is an error, so
/// the process exits 1, before anything is served. `SKYOAUTH_LOCAL_SOCKET`
/// is read first, right after the signal handlers, and checked by its form
/// ([`local_transport::socket_path_setting`]), so a value it refuses stops
/// the start before any database connection; `SKYOAUTH_ADDR` is read with
/// the rest of the configuration, before the server connects, so an
/// address that does not parse refuses the start then.
///
/// After the checks it binds the deployment-local socket, not yet served
/// (`docs/proposals/local-socket-binding.md`, section 3): an INFO line
/// names its path; a socket directory with a group or other write bit,
/// sticky or not, which the operator's client refuses, and any bind
/// refusal ([`local_transport::BindError`], another instance's socket
/// among them) refuse the start (exit 1): the socket is the only path to
/// bootstrap and recovery. Then it binds the HTTP listener, so an address
/// it cannot listen on (one in use, say) refuses the start (exit 1) before
/// anything is written; a refusal from here to the mirror's end drops both
/// bound listeners, which removes the socket, before the pool closes. It
/// then reads the audit sink's configuration once and mirrors the
/// deployment configuration, `SKYOAUTH_SINGLE_ACTOR_MODE`, the sink's
/// digest (none for a partial or invalid configuration) and the signature
/// algorithm policy (`SKYOAUTH_SIGNATURE_ALGORITHMS`, read and checked with
/// the rest of the configuration, before the server connects), into the
/// instance security policy row ([`mirror::sync_with_algorithms`], one
/// transaction as the runtime role, inserting the row if there is none),
/// and only after the mirror committed does it accept connections, on the
/// socket first, then on the HTTP listener. A bound listener serves
/// nothing: connections wait in its backlog until then, and are closed with
/// it if the start is refused. A mirror that fails refuses the start (exit
/// 1, fail closed: the row would not reflect the deployment), and so does
/// a configured policy that widens the row's (a key the row's policy
/// refuses that the configured policy flags or allows) unless
/// `SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING` is exactly the
/// acknowledgement the refusal prints (W1); with that variable set to
/// another value, a WARN `signature_algorithm.widening_acknowledged` that
/// does not show it says it did not match. A changed row is a WARN naming
/// the columns, never a digest. With a key `flagged` or `blocked`, the
/// server then counts the enabled keyset versions, operator credentials and
/// checkers on each such key, bounded as the mirror, and logs one WARN
/// `signature_algorithm.flagged` per flagged key and one WARN
/// `signature_algorithm.blocked` per blocked key before it serves; a count
/// that fails or runs out of time is a WARN, never a refusal, and a stop
/// signal during it exits 0 without serving.
/// A sink configuration with no sink variable is an INFO line. A partial or invalid one never stops the
/// server (IR-053; A19): a [`SinkTask::config_error`] task forwards nothing and raises
/// `audit_sink.config_invalid`, naming the variable, at once and every 60
/// seconds. A configured sink gets a [`SinkTask`] on a handle of the
/// runtime pool, spawned before the listener serves: it validates the sink
/// in the background (a failure alerts and is retried; it never stops the
/// server) and then forwards. Whatever the sink's configuration, a
/// [`SealTask`] on the same pool seals signature issuance records into the
/// audit chain. The stop signal ends both tasks, the socket and
/// the HTTP listener together, and so does an end of the HTTP listener
/// without one. The socket stops accepting, removes its path and waits for
/// its open requests, at most [`local_transport::SHUTDOWN_GRACE`]; the
/// server waits for it and for the sink task (within its bound, so the
/// forwarder releases its lease), both at once, after the HTTP listener
/// drained and before the pool closes, so no request of the socket loses
/// its connection to the pool's close. The socket's task ends early only
/// by a panic: that is logged, stops the server as a signal would, and
/// exits 1, since a server without its socket does not keep serving.
///
/// The admin listener ([`AdminListener`], `docs/proposals/s7-admin-listener.md`,
/// 7.5 item 5) is read with the rest of the configuration, before the
/// server connects: no `SKYOAUTH_ADMIN_*` variable set is one INFO line and
/// no admin listener; a partial or invalid configuration (a file that
/// cannot be read or parsed, a server key that does not match its
/// certificate, request timeouts out of bounds among them) refuses the
/// start naming the variable, never its value or a file's content, and so
/// does a pool of fewer than 3 connections (naming
/// `SKYOAUTH_DATABASE_MAX_CONNECTIONS`); a wildcard address is a WARN. It
/// is bound right after the HTTP listener, checked against that
/// listener's bound address (an HTTP port 0 as the port it was given), so
/// an address in use or overlapping refuses the start before the mirror
/// writes, and served after the socket, before HTTP. The stop signal stops
/// it with the others: it stops accepting, answers the requests in flight
/// within its drain's grace (10 s, at most its longest request deadline),
/// aborts the rest, and the server joins its task before the pool closes.
/// The join is needed: closing the pool waits only for connections checked
/// out, and a request whose head or body is still arriving, or one between
/// its phases, holds none, so without the join the process would exit
/// under it. Its task ends early only by a panic, which stops the server
/// as the socket's does (exit 1).
///
/// The replay digest keys ([`replay_keys`], `SKYOAUTH_REPLAY_KEYS_FILE`)
/// are read right after the admin listener's configuration, before the
/// server connects: an unset variable is one INFO line, an invalid file or
/// key file refuses the start (exit 1) naming the variable, never a value,
/// a path or key material, and a retiring key whose drain has ended is a
/// WARN.
///
/// The issuance backlog bound ([`IssuanceBound::from_lookup`]) is read
/// before the server connects too: a value that is not a number in range
/// refuses the start naming its variable. The sink's forwarder and the
/// sealing task alert at half of it.
///
/// With `SKYOAUTH_SIGNING_KEY_DIR` set ([`signing_key_dir`]; a relative
/// path refuses the start before the server connects), the active issuer
/// key is loaded from it after the mirror ([`active_signing_key`]).
///
/// The signal handlers are installed first, so a stop signal that arrives
/// while the server connects, runs the checks (which can wait on a lock,
/// up to the acquire timeout) or binds the socket is not lost, also when
/// the server runs as PID 1, which has no default action for SIGTERM: the
/// server then drops what it bound, closes its pool and exits 0 without
/// serving.
#[cfg(unix)]
async fn serve() -> Result<(), String> {
    let mut shutdown = Box::pin(shutdown_signal().map_err(|err| err.to_string())?);
    let socket_path =
        local_transport::socket_path_setting(std::env::var_os(SOCKET_PATH_VAR).as_deref())
            .map_err(|err| format!("the server refuses to start: {err}"))?;
    // Only `migrate` reads the migrate URL; the server should not carry the
    // owner's credential (runtime-role proposal, R7).
    if std::env::var_os(MIGRATE_URL_VAR).is_some_and(|url| !url.is_empty()) {
        tracing::warn!(
            "{MIGRATE_URL_VAR} is set in the server's environment; only migrate reads it, \
             so remove the migrate role's credential from the server's environment"
        );
    }
    let config = DatabaseConfig::from_env().map_err(|err| err.to_string())?;
    let single_actor_mode =
        persistence::single_actor_mode_from_env().map_err(|err| err.to_string())?;
    let algorithms = ConfiguredAlgorithms {
        policy: persistence::signature_algorithms_from_env()
            .map_err(|err| format!("the server refuses to start: {err}"))?,
        acknowledge_widening: persistence::acknowledge_algorithms_widening_from_env(),
    };
    let addr = listen_addr().await?;
    let admin = admin_listener(config.max_connections()).await?;
    // Held while the server runs; nothing consumes a single-use proof yet
    // (M2 WP9 will digest under them).
    let _replay_keys = replay_keys().await?;
    let signing_key_dir = signing_key_dir()?;
    // Read once: the forwarder and the sealing task alert at half of the
    // bound issuance is refused past.
    let issuance_bound = IssuanceBound::from_lookup(|var| std::env::var_os(var))
        .map_err(|err| format!("the server refuses to start: {err}"))?;
    // A token-issuing replica also names its issuer, connects as the
    // exchange role and fetches trust sources' keys.
    let (issuing, exchange) = match signing_key_dir {
        None => (None, None),
        Some(_) => (
            Some((
                token_route::issuer_url(std::env::var_os(token_route::ISSUER_URL_VAR)).map_err(
                    |err| {
                        format!(
                            "the server refuses to start: {} {err}",
                            token_route::ISSUER_URL_VAR
                        )
                    },
                )?,
                egress()?,
            )),
            Some(
                DatabaseConfig::exchange_from_env()
                    .map_err(|err| format!("the server refuses to start: {err}"))?,
            ),
        ),
    };
    tracing::info!(database = ?config, "connecting");
    let refused = |err: persistence::StartError| format!("the server refuses to start: {err}");
    let runtime = tokio::select! {
        runtime = persistence::open_runtime(&config) => runtime.map_err(refused)?,
        () = &mut shutdown => {
            tracing::info!("stop signal received while connecting; not serving");
            return Ok(());
        }
    };
    let checked = tokio::select! {
        checked = runtime.check() => Some(checked),
        () = &mut shutdown => None,
    };
    let start = match checked {
        Some(Ok(start)) => start,
        Some(Err(err)) => {
            runtime.pool().close().await;
            return Err(refused(err));
        }
        None => {
            tracing::info!("stop signal received during the start checks; not serving");
            runtime.pool().close().await;
            return Ok(());
        }
    };
    tracing::info!(schema = %start.schema, "start checks passed");
    // The JWKS reads on connections of its own: the route is
    // unauthenticated, and takes none from the listeners, the socket or the
    // audit sink.
    let jwks_pool = runtime.side_pool(skyoauth_service::JWKS_POOL_SIZE);
    let pool = runtime.into_pool();
    // The exchange group role, where the deployment names it: then the only
    // expected writer. Otherwise a token-issuing replica takes the roles of
    // its exchange login.
    let mut intended_writers: Vec<String> = std::env::var(persistence::EXCHANGE_ROLE_VAR)
        .into_iter()
        .filter(|role| !role.is_empty())
        .collect();
    let exchange_pool = match exchange {
        None => None,
        Some(exchange) => {
            let opened = tokio::select! {
                opened = open_exchange_pool(&exchange, &pool) => Some(opened),
                () = &mut shutdown => None,
            };
            match opened {
                Some(Ok((opened, roles))) => {
                    if intended_writers.is_empty() {
                        intended_writers = roles;
                    }
                    Some(opened)
                }
                Some(Err(err)) => {
                    pool.close().await;
                    return Err(err);
                }
                None => {
                    tracing::info!("stop signal received on the exchange pool; not serving");
                    pool.close().await;
                    return Ok(());
                }
            }
        }
    };
    // The runtime role's warnings, once the exchange role, whose inserts of
    // the exchange matrix are expected, is known.
    for notice in &start.notices {
        if !persistence::is_intended_writer(notice, &intended_writers) {
            tracing::warn!("{notice}");
        }
    }
    // Both listeners are bound before the mirror and served only after it
    // and the sink task's start: a start that cannot bind either writes
    // nothing to the policy row. The socket first, after the checks, so no
    // socket exists before they passed.
    let bound = tokio::select! {
        bound = bind_local_socket(&socket_path, &pool) => Some(bound),
        () = &mut shutdown => None,
    };
    let local = match bound {
        Some(Ok(local)) => local,
        Some(Err(err)) => {
            pool.close().await;
            return Err(err);
        }
        None => {
            tracing::info!(
                "stop signal received while binding the deployment-local socket; not serving"
            );
            pool.close().await;
            return Ok(());
        }
    };
    let listener = match TcpListener::bind(&addr[..]).await {
        Ok(listener) => listener,
        Err(err) => {
            // Removes the socket before the pool closes.
            drop(local);
            pool.close().await;
            return Err(format!(
                "the server refuses to start: it cannot listen on {ADDR_VAR}: {err}"
            ));
        }
    };
    // Checked against the HTTP listener's bound address, then bound: before
    // the mirror, so an address in use writes nothing.
    let admin = match admin {
        None => None,
        Some((admin, timeouts)) => match admin.bind(&[&listener]).await {
            Ok(bound) => Some((bound, timeouts)),
            Err(err) => {
                // Removes the socket before the pool closes.
                drop((local, listener));
                pool.close().await;
                return Err(format!("the server refuses to start: {err}"));
            }
        },
    };
    // Dropped together on every refusal below, which removes the socket.
    let listeners = (local, listener, admin);
    // Read once: the mirror and the sink task see the same configuration.
    let sink_config = SinkConfig::from_env();
    let deployment = Deployment {
        single_actor_mode,
        sink: match &sink_config {
            Ok(Some(sink)) => MirroredSink::Configured {
                digest: sink.digest(),
            },
            // IR-053: a partial or invalid sink is not configured.
            Ok(None) | Err(_) => MirroredSink::Absent,
        },
    };
    // Bounded by the database's own timeouts (the acquire timeout, per
    // statement) and, as a whole, by twice the acquire timeout.
    let bound = config.acquire_timeout();
    let ids = RandomIds::new();
    let mirrored = tokio::select! {
        mirrored = tokio::time::timeout(
            bound.saturating_mul(2),
            mirror::sync_with_algorithms(
                &pool,
                &deployment,
                &algorithms,
                &ids,
                SystemTime::now(),
                bound,
            ),
        ) => Some(mirrored),
        () = &mut shutdown => None,
    };
    let outcome = match mirrored {
        Some(Ok(Ok(outcome))) => outcome,
        Some(Ok(Err(err))) => {
            log_unmatched_acknowledgement(&err, &algorithms);
            drop(listeners);
            pool.close().await;
            return Err(refused_by_mirror(&err.to_string()));
        }
        Some(Err(_)) => {
            drop(listeners);
            pool.close().await;
            return Err(refused_by_mirror(&format!(
                "the policy mirror did not finish within twice {}",
                persistence::ACQUIRE_TIMEOUT_VAR
            )));
        }
        None => {
            tracing::info!("stop signal received during the policy mirror; not serving");
            drop(listeners);
            pool.close().await;
            return Ok(());
        }
    };
    let (local, listener, admin) = listeners;
    log_mirror(&outcome, &deployment, &algorithms.policy);
    log_algorithm_policy(&outcome, &algorithms.policy);
    // Logs only (U6): a count that fails or runs out of time is a WARN,
    // never a refusal; one dropped mid-statement closes its connection.
    if !algorithms
        .policy
        .keys_in(AlgorithmState::Flagged)
        .is_empty()
        || !algorithms
            .policy
            .keys_in(AlgorithmState::Blocked)
            .is_empty()
    {
        // Each count is bounded on its own, so one that runs out of time
        // leaves the others their full bound.
        let blocked: Vec<&'static str> = algorithms
            .policy
            .keys_in(AlgorithmState::Blocked)
            .into_iter()
            .map(PolicyKey::name)
            .collect();
        let counted = tokio::select! {
            counted = async {
                let versions = tokio::time::timeout(
                    bound.saturating_mul(2),
                    registry::count_keyset_versions_by_policy_key(&pool, bound),
                )
                .await
                .ok();
                let identities = tokio::time::timeout(
                    bound.saturating_mul(2),
                    registry::count_identities_by_policy_key(&pool, bound),
                )
                .await
                .ok();
                // After the mirror's commit: the row's blocked keys are these.
                let lockout = if blocked.is_empty() {
                    None
                } else {
                    Some(
                        tokio::time::timeout(
                            bound.saturating_mul(2),
                            registry::security_admin_lockout(&pool, bound, &blocked),
                        )
                        .await
                        .ok(),
                    )
                };
                (versions, identities, lockout)
            } => Some(counted),
            () = &mut shutdown => None,
        };
        match counted {
            Some((versions, identities, lockout)) => {
                log_flagged_counts(&algorithms.policy, versions, identities);
                if let Some(lockout) = lockout {
                    log_security_admin_lockout(&algorithms.policy, lockout);
                }
            }
            None => {
                tracing::info!(
                    "stop signal received while counting the flagged and blocked keys; not serving"
                );
                drop((local, listener, admin));
                pool.close().await;
                return Ok(());
            }
        }
    }
    // For the warning below; read here, where the stop signal still ends
    // the start.
    let published = tokio::select! {
        published = tokio::time::timeout(
            bound.saturating_mul(2),
            registry::any_published_issuer_key(&pool, bound),
        ) => Some(published),
        () = &mut shutdown => None,
    };
    let Some(published) = published else {
        tracing::info!("stop signal received while reading the issuer keys; not serving");
        drop((local, listener, admin));
        pool.close().await;
        return Ok(());
    };
    let signing_key = match signing_key_dir {
        None => None,
        Some(dir) => {
            let loaded = tokio::select! {
                loaded = active_signing_key(&pool, dir, bound) => Some(loaded),
                () = &mut shutdown => None,
            };
            let Some(loaded) = loaded else {
                tracing::info!("stop signal received while loading the signing key; not serving");
                drop((local, listener, admin));
                pool.close().await;
                return Ok(());
            };
            match loaded {
                Ok(key) => key,
                Err(refusal) => {
                    drop((local, listener, admin));
                    pool.close().await;
                    return Err(refusal);
                }
            }
        }
    };
    let mirrored_digest = if outcome.mirror.created || outcome.mirror.digest_changed {
        MirroredDigest::Changed
    } else {
        MirroredDigest::Unchanged
    };
    let sink_usable = matches!(sink_config, Ok(Some(_)));
    // One stop for the HTTP listener, the socket and the sink task: each
    // waits until `stop` is dropped, on the stop signal, when the HTTP
    // listener fails or ends without one, or when the socket's task ends
    // early.
    let (stop, _) = watch::channel(());
    let sink_task = match sink_config {
        Ok(None) => {
            tracing::warn!(
                alert = "audit_sink.not_configured",
                "no audit sink is configured ({} is not set); audit events are not forwarded",
                audit_sink::ENDPOINT_VAR
            );
            None
        }
        // Never a refusal (IR-053; A19): the task alerts, naming the
        // variable, and forwards nothing; the server serves.
        Err(err) => Some(SinkTask::config_error(err, stopped(&stop))),
        Ok(Some(sink)) => {
            // D6d: the previous sink, drained in a handover. Never a
            // refusal: an invalid one is alerted and not drained.
            let previous = SinkConfig::previous_from_env().unwrap_or_else(|err| {
                tracing::error!(
                    alert = "audit_sink.previous_config_invalid",
                    variable = err.variable(),
                    "audit sink: {err}; nothing is drained to the previous sink"
                );
                None
            });
            match SinkTask::spawn(
                pool.clone(),
                sink,
                previous,
                mirrored_digest,
                issuance_bound,
                stopped(&stop),
            ) {
                Ok(task) => {
                    tracing::info!("audit sink configured; validating it in the background");
                    Some(task)
                }
                Err(err) => {
                    tracing::error!(
                        alert = "audit_sink.init_failed",
                        "{err}; audit events are not forwarded"
                    );
                    None
                }
            }
        }
    };
    // A usable sink whose task did not start: the row may still hold an
    // earlier start's validation, which the issuer key writes must not
    // trust.
    let forwarder_failed = sink_usable && sink_task.is_none();
    // No health signal carries it, so the start says so (IR-053): issuer
    // keys are published, and nothing forwards their events.
    if !sink_usable || forwarder_failed {
        match published {
            Ok(Ok(false)) => {}
            Ok(Ok(true)) => tracing::warn!(
                alert = "issuer_key.audit_sink_not_ready",
                "issuer keys are published and their audit events are not forwarded: no usable audit sink is configured, or its task did not start"
            ),
            Ok(Err(_)) | Err(_) => tracing::warn!(
                alert = "issuer_key.check_failed",
                "audit events are not forwarded, and whether issuer keys are published could not be read"
            ),
        }
    }
    // The socket first, then the admin listener, then HTTP: nothing is
    // served before the checks, the mirror and the sink task's start.
    let seal_task = SealTask::spawn(pool.clone(), issuance_bound, stopped(&stop));
    let mut local_task = tokio::spawn(local.serve(stopped(&stop)));
    let mut admin_task = admin.map(|(admin, timeouts)| {
        let mut state =
            AdminState::new(pool.clone(), Arc::new(SystemClock)).with_timeouts(timeouts);
        if forwarder_failed {
            state = state.with_failed_sink_forwarder();
        }
        tokio::spawn(admin.serve(state, stopped(&stop)))
    });
    // Both pools stay open while serving.
    let app = skyoauth_service::app(jwks_pool.clone());
    // Only a token-issuing replica serves the token route and the metadata
    // that names it.
    let app = match (&exchange_pool, issuing) {
        (Some(exchange_pool), Some((issuer, egress))) => {
            let app = app.merge(metadata::router(&issuer));
            let issuance = signing_key.map(|key| {
                let clock = Box::new(SystemTime::now);
                Arc::new(Issuance::new(key, issuer, issuance_bound, clock))
            });
            app.merge(token_route::router(exchange_pool.clone(), issuance, egress))
        }
        _ => app
            .merge(metadata::unserved())
            .merge(token_route::unserved()),
    };
    let http = listen(listener, app, stopped(&stop));
    let (result, local_joined, admin_joined) =
        until_stopped(http, &mut shutdown, &mut local_task, &mut admin_task, stop).await;
    // The socket's open requests, the admin listener's drain and the sink
    // task, at once, before the pool closes: no request of the socket or
    // the admin listener loses its connection to it. The admin task's join
    // also keeps the process alive for a request holding no pool connection
    // (its head or body still arriving), which the pool's close does not
    // wait for.
    let local_done = async {
        if !local_joined {
            let _ = (&mut local_task).await;
        }
    };
    let admin_done = async {
        if let Some(task) = admin_task.as_mut()
            && !admin_joined
        {
            let _ = task.await;
        }
    };
    let sink_done = async {
        if let Some(task) = sink_task {
            task.wait().await;
        }
    };
    tokio::join!(local_done, admin_done, sink_done, seal_task.wait());
    jwks_pool.close().await;
    // Waits for the exchanges whose callers left: the server bounds the
    // verifier's read, and a finalize has a deadline. The wait is bounded
    // here too, so a connection that does not answer cannot hold the stop.
    if let Some(exchange_pool) = exchange_pool
        && tokio::time::timeout(Duration::from_secs(10), exchange_pool.close())
            .await
            .is_err()
    {
        tracing::warn!("the exchange pool did not close in 10 s");
    }
    pool.close().await;
    result
}

/// A future that resolves once `stop` is dropped.
#[cfg(unix)]
fn stopped(stop: &watch::Sender<()>) -> impl Future<Output = ()> + Send + use<> {
    let mut stopped = stop.subscribe();
    async move {
        // Only the sender's drop ends the wait: nothing is ever sent.
        let _ = stopped.changed().await;
    }
}

/// Serves until the first of the HTTP listener, the stop signal and a
/// sibling task ends, then drops `stop`, on which the others stop, and
/// waits for the HTTP listener to drain. Returns the server's result, and
/// whether the socket's and the admin listener's tasks are joined already.
#[cfg(unix)]
async fn until_stopped(
    http: impl Future<Output = std::io::Result<()>>,
    shutdown: impl Future<Output = ()>,
    local_task: &mut tokio::task::JoinHandle<()>,
    admin_task: &mut Option<tokio::task::JoinHandle<()>>,
    stop: watch::Sender<()>,
) -> (Result<(), String>, bool, bool) {
    tokio::pin!(http);
    let ended = tokio::select! {
        result = &mut http => Ended::Http(result),
        () = shutdown => Ended::Signal,
        joined = local_task => Ended::Local(joined),
        joined = early_end(admin_task) => Ended::Admin(joined),
    };
    drop(stop);
    match ended {
        Ended::Http(result) => (result.map_err(|err| err.to_string()), false, false),
        Ended::Signal => (http.await.map_err(|err| err.to_string()), false, false),
        Ended::Local(joined) => {
            let panicked = joined.as_ref().is_err_and(tokio::task::JoinError::is_panic);
            tracing::error!(
                panicked,
                "the deployment-local socket stopped serving before the stop signal; \
                 stopping the server"
            );
            let _ = http.await;
            (
                Err("the server stopped: the deployment-local socket stopped serving".to_owned()),
                true,
                false,
            )
        }
        Ended::Admin(joined) => {
            let panicked = joined.as_ref().is_err_and(tokio::task::JoinError::is_panic);
            tracing::error!(
                panicked,
                "the admin listener stopped serving before the stop signal; stopping the server"
            );
            let _ = http.await;
            (
                Err("the server stopped: the admin listener stopped serving".to_owned()),
                false,
                true,
            )
        }
    }
}

/// The end of the admin listener's task, if there is one; never, if there
/// is none.
#[cfg(unix)]
async fn early_end(
    task: &mut Option<tokio::task::JoinHandle<()>>,
) -> Result<(), tokio::task::JoinError> {
    match task {
        Some(task) => task.await,
        None => std::future::pending().await,
    }
}

/// The admin listener of the `SKYOAUTH_ADMIN_*` variables and the request
/// timeouts of its state (`SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS`,
/// `SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS`), or `None` when no admin listener
/// variable is set (one INFO line). Read off the runtime's workers: the
/// address is resolved and the files are read. A refusal names the
/// variable, never its value or a file's content; a configured listener
/// with a pool of fewer than [`ADMIN_MIN_POOL_SIZE`] connections
/// (`max_connections`) is refused naming `SKYOAUTH_DATABASE_MAX_CONNECTIONS`.
#[cfg(unix)]
async fn admin_listener(
    max_connections: u32,
) -> Result<Option<(AdminListener, AdminTimeouts)>, String> {
    let refused = |err: &dyn std::fmt::Display| format!("the server refuses to start: {err}");
    let listener =
        tokio::task::spawn_blocking(|| AdminListener::from_lookup(|var| std::env::var_os(var)))
            .await
            .map_err(|err| refused(&err))?
            .map_err(|err| refused(&err))?;
    let Some(listener) = listener else {
        return Ok(None);
    };
    let timeouts =
        AdminTimeouts::from_lookup(|var| std::env::var_os(var)).map_err(|err| refused(&err))?;
    if max_connections < ADMIN_MIN_POOL_SIZE {
        return Err(refused(&format_args!(
            "the admin listener needs {} of at least {ADMIN_MIN_POOL_SIZE}: its requests in \
             flight take the pool's connections less 2, so a smaller pool would leave the \
             deployment-local socket and the audit sink one connection or none",
            persistence::MAX_CONNECTIONS_VAR
        )));
    }
    Ok(Some((listener, timeouts)))
}

/// The replay digest keys of `SKYOAUTH_REPLAY_KEYS_FILE` ([`ReplayKeys`],
/// M2 WP1), or `None` when the variable is unset or empty (one INFO line;
/// allowed while nothing consumes a single-use proof). Read off the
/// runtime's workers: the files are read. An invalid configuration refuses
/// the start naming the variable, never a value, a path or key material. A
/// retiring key whose drain has already ended is one WARN line, naming its
/// position in the file's `retiring` list, never a refusal.
#[cfg(unix)]
async fn replay_keys() -> Result<Option<ReplayKeys>, String> {
    let refused = |err: &dyn std::fmt::Display| format!("the server refuses to start: {err}");
    let keys = tokio::task::spawn_blocking(|| ReplayKeys::from_lookup(|var| std::env::var_os(var)))
        .await
        .map_err(|err| refused(&err))?
        .map_err(|err| refused(&err))?;
    let Some(keys) = keys else {
        tracing::info!(
            "{REPLAY_KEYS_FILE_VAR} is not set: no replay digest keys (nothing consumes a \
             single-use proof yet)"
        );
        return Ok(None);
    };
    let now = SystemTime::now();
    for (index, retiring) in keys.retiring().iter().enumerate() {
        if retiring.drain_until() <= now {
            tracing::warn!(
                "retiring key {} of {REPLAY_KEYS_FILE_VAR} has drained (its cutover_at plus \
                 max_proof_ttl_seconds plus 240 seconds has passed): nothing is written under \
                 it any more, so it may be removed from the file",
                index + 1
            );
        }
    }
    tracing::info!(
        retiring = keys.retiring().len(),
        "replay digest keys read from {REPLAY_KEYS_FILE_VAR}"
    );
    Ok(Some(keys))
}

/// The pool of the exchange role, after R8's start checks against the
/// exchange matrix, and the roles its login is a member of. Refused unless
/// it reaches the database and schema that `runtime`, the checked runtime
/// pool, does ([`persistence::RuntimePool::check_beside`]): the exchange
/// must read the authority the admin paths write.
#[cfg(unix)]
async fn open_exchange_pool(
    config: &DatabaseConfig,
    runtime: &PgPool,
) -> Result<(PgPool, Vec<String>), String> {
    let refused = |err: persistence::StartError| {
        let err = persistence::StartError::Exchange(Box::new(err));
        format!("the server refuses to start: {err}")
    };
    let exchange = persistence::open_exchange(config).await.map_err(refused)?;
    let report = match exchange.check().await {
        Ok(report) => report,
        Err(err) => {
            exchange.pool().close().await;
            return Err(refused(err));
        }
    };
    for notice in &report.notices {
        tracing::warn!("exchange role: {notice}");
    }
    match exchange.check_beside(runtime).await {
        Ok(roles) => Ok((exchange.into_pool(), roles)),
        Err(err) => {
            exchange.pool().close().await;
            Err(format!("the server refuses to start: {err}"))
        }
    }
}

/// The egress fetcher of the `SKYOAUTH_EGRESS_*` variables
/// ([`Egress::from_lookup`]).
fn egress() -> Result<Egress, String> {
    Egress::from_lookup(|var| std::env::var_os(var))
        .map_err(|err| format!("the server refuses to start: {err}"))
}

/// The signing key directory (`SKYOAUTH_SIGNING_KEY_DIR`; U3): set, this
/// replica issues tokens (lead decision: the role follows from what is
/// configured), and it must be an absolute path. Unset or empty, the
/// replica reads no signing key.
#[cfg(unix)]
fn signing_key_dir() -> Result<Option<PathBuf>, String> {
    let Some(dir) = std::env::var_os(SIGNING_KEY_DIR_VAR).filter(|dir| !dir.is_empty()) else {
        tracing::info!("{SIGNING_KEY_DIR_VAR} is not set: this replica signs no token");
        return Ok(None);
    };
    let dir = PathBuf::from(dir);
    if !dir.is_absolute() {
        return Err(format!(
            "the server refuses to start: {SIGNING_KEY_DIR_VAR} must be an absolute path"
        ));
    }
    if !dir.is_dir() {
        tracing::warn!("{SIGNING_KEY_DIR_VAR} does not name a directory: no key can be loaded");
    }
    Ok(Some(dir))
}

/// The active issuer key, loaded from `dir`, the signing key directory, at
/// start; a promotion takes effect at the next one (U3). A read of the key's
/// row that fails or takes longer than twice `bound` refuses the start (lead
/// ruling): a replica does not serve not knowing its key. Otherwise the
/// start goes on: with no key loaded the replica serves, and signs nothing.
/// An active, enabled key that is past its `valid_until` or does not load is
/// an alert naming its `kid` and why, never the key, its reference or a
/// path. A standby's file is not read.
#[cfg(unix)]
async fn active_signing_key(
    pool: &PgPool,
    dir: PathBuf,
    bound: Duration,
) -> Result<Option<SigningKey>, String> {
    let refused = |err: &dyn std::fmt::Display| {
        format!("the server refuses to start: the active issuer key could not be read: {err}")
    };
    let row = tokio::time::timeout(
        bound.saturating_mul(2),
        registry::read_active_issuer_key(pool, bound),
    )
    .await
    .map_err(|err| refused(&err))?
    .map_err(|err| refused(&err))?;
    let Some(row) = row.filter(|row| row.status == Status::Enabled) else {
        tracing::warn!("no enabled issuer key is active: this replica signs no token");
        return Ok(None);
    };
    let kid = row.kid.clone();
    if row
        .valid_until
        .is_some_and(|until| until <= SystemTime::now())
    {
        tracing::error!(
            alert = "issuer_key.signing_key_unavailable",
            kid,
            "the active issuer key is past its valid_until, so this replica signs no token"
        );
        return Ok(None);
    }
    let loaded = tokio::task::spawn_blocking(move || {
        SigningKey::load(
            &dir,
            &KeyRegistration {
                kid: &row.kid,
                algorithm: &row.algorithm,
                public_key: &row.public_key,
                signing_key_reference: &row.signing_key_reference,
            },
        )
    })
    .await;
    match loaded {
        Ok(Ok(key)) => {
            tracing::info!(kid = key.kid(), "signing key loaded");
            Ok(Some(key))
        }
        Ok(Err(err)) => {
            tracing::error!(
                alert = "issuer_key.signing_key_unavailable",
                kid,
                "the active issuer key is not loaded, so this replica signs no token: {err}"
            );
            Ok(None)
        }
        Err(err) => {
            tracing::error!(
                alert = "issuer_key.signing_key_unavailable",
                kid,
                "loading the signing key failed, so this replica signs no token: {err}"
            );
            Ok(None)
        }
    }
}

/// The smallest pool (`SKYOAUTH_DATABASE_MAX_CONNECTIONS`) the server
/// serves the admin listener with: its in-flight cap is the pool's size
/// less 2 (`docs/proposals/s7-admin-listener.md`, 7.5 item 11; the lead's
/// default of 2026-12-17, for the owner to confirm), and a pool of 1 or 2
/// would leave the deployment-local socket's recovery path and the audit
/// sink one connection or none.
#[cfg(unix)]
const ADMIN_MIN_POOL_SIZE: u32 = 3;

/// What ended serving first.
#[cfg(unix)]
enum Ended {
    /// The HTTP listener, without a stop signal (failed, say).
    Http(std::io::Result<()>),
    /// The stop signal.
    Signal,
    /// The deployment-local socket's task, which ends early only by a
    /// panic.
    Local(Result<(), tokio::task::JoinError>),
    /// The admin listener's task, which ends early only by a panic.
    Admin(Result<(), tokio::task::JoinError>),
}

/// Without Unix sockets there is no deployment-local transport, and the
/// server refuses to start (exit 1) once its signal handlers are installed,
/// before it reads anything else: the socket is the only path to bootstrap
/// and recovery.
#[cfg(not(unix))]
async fn serve() -> Result<(), String> {
    let _shutdown = shutdown_signal().map_err(|err| err.to_string())?;
    Err(
        "the service needs the deployment-local Unix socket, which this platform does not have"
            .to_owned(),
    )
}

/// The INFO line naming the path, the check of the socket's directory,
/// then the bind of the transport on the runtime pool, not yet served.
/// Every refusal names the variable, never the path.
#[cfg(unix)]
async fn bind_local_socket(path: &Path, pool: &PgPool) -> Result<LocalListener, String> {
    tracing::info!(path = %path.display(), "binding the deployment-local socket");
    check_socket_directory(path)?;
    LocalTransport::new(
        pool.clone(),
        Arc::new(SystemClock),
        Arc::new(RandomIds::new()),
        None,
    )
    .bind(path)
    .await
    .map_err(|err| format!("the server refuses to start: it cannot bind {SOCKET_PATH_VAR}: {err}"))
}

/// Refuses a socket directory with a group or other write bit, sticky or
/// not. The transport alone binds in a sticky directory such as `/tmp`,
/// but the operator's client refuses one (`SharedDirectory`), so a server
/// bound there could be neither bootstrapped nor recovered. The directory
/// is read as [`std::fs::symlink_metadata`] reads it; anything that is not
/// a directory (missing, a symbolic link) is left to the transport's own
/// refusal, which checks the directory again by its open descriptor.
#[cfg(unix)]
fn check_socket_directory(path: &Path) -> Result<(), String> {
    let Some(directory) = path.parent() else {
        return Ok(());
    };
    match std::fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.is_dir() && metadata.permissions().mode() & 0o022 != 0 => {
            Err(format!(
                "the server refuses to start: {SOCKET_PATH_VAR}: the socket's directory is \
                 writable by its group or others (sticky or not), which the operator's client \
                 refuses: give the socket a directory of its own, owned by the service's user \
                 or root, mode 0755 or narrower"
            ))
        }
        _ => Ok(()),
    }
}

/// The error of a start the policy mirror refused: `reason` names no value
/// of the configuration, no URL and no digest.
fn refused_by_mirror(reason: &str) -> String {
    format!(
        "the server refuses to start: the instance security policy row could not be \
         brought in line with the deployment configuration: {reason}"
    )
}

/// The mirror's one log line: INFO when it created the row or the row
/// already matched, WARN (`policy_mirror.changed`) naming the changed
/// columns, never a digest (O7(b) of
/// `docs/proposals/mirror-revision-rule.md`: the mismatch's log line).
fn log_mirror(outcome: &SyncOutcome, deployment: &Deployment, policy: &AlgorithmPolicy) {
    let sink = match deployment.sink {
        MirroredSink::Absent => "absent",
        MirroredSink::Configured { .. } => "configured",
    };
    if outcome.mirror.created {
        tracing::info!(
            instance_id = %outcome.mirror.instance_id,
            single_actor_mode = deployment.single_actor_mode,
            sink,
            signature_algorithms = %policy,
            "instance security policy row created from the deployment configuration"
        );
        return;
    }
    let changed = outcome.changed_columns();
    if changed.is_empty() {
        tracing::info!(
            revision = outcome.mirror.revision,
            "instance security policy row matches the deployment configuration"
        );
    } else {
        // The policy texts are canonical key=state pairs, no secret.
        let from = outcome
            .algorithms_changed_from
            .as_ref()
            .map_or_else(|| policy.canonical(), AlgorithmPolicy::canonical);
        tracing::warn!(
            alert = "policy_mirror.changed",
            columns = %changed.join(","),
            single_actor_mode = deployment.single_actor_mode,
            sink,
            signature_algorithms_from = %from,
            signature_algorithms = %policy,
            revision = outcome.mirror.revision,
            "the deployment configuration differed from the instance security policy row; \
             the row now mirrors it, at the same revision"
        );
    }
}

/// The start's WARN lines on the signature algorithm policy: whether a
/// set `SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING` matched (each
/// start while it is set), and the recovery key's exemption whenever
/// `ed25519` is not `allowed` (U1).
fn log_algorithm_policy(outcome: &SyncOutcome, policy: &AlgorithmPolicy) {
    match outcome.acknowledgement {
        Acknowledgement::NotSet => {}
        Acknowledgement::Applied => tracing::warn!(
            alert = "signature_algorithm.widening_acknowledged",
            signature_algorithms = %policy,
            "{ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR} matched the widening this start applied; \
             it matches no later start, so remove it from the deployment"
        ),
        Acknowledgement::Ignored => tracing::warn!(
            alert = "signature_algorithm.widening_acknowledged",
            "{ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR} is set, but this start widened nothing, so \
             it was ignored; remove it from the deployment"
        ),
    }
    if !outcome.unknown_algorithm_keys.is_empty() {
        tracing::warn!(
            alert = "signature_algorithm.unknown_keys",
            keys = %outcome.unknown_algorithm_keys.join(","),
            "the instance security policy row holds signature algorithm keys this release does \
             not know; it does not enforce them and keeps them in the row"
        );
    }
    if policy.recovery_key_exempt() {
        tracing::warn!(
            alert = "signature_algorithm.recovery_key_exempt",
            ed25519 = %policy.state(PolicyKey::Ed25519),
            "{SIGNATURE_ALGORITHMS_VAR} does not allow ed25519, but the recovery key is exempt \
             and stays Ed25519"
        );
    }
}

/// The WARN of a set `SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING`
/// on a start the mirror refused because the acknowledgement does not
/// match the widening ([`MirrorError::WideningNotAcknowledged`]): a stale
/// or mistyped value. Like the lines of [`log_algorithm_policy`], it never
/// shows the configured value; the refusal names the one that would pass.
/// Nothing for any other refusal, which says nothing of whether it matched.
fn log_unmatched_acknowledgement(err: &MirrorError, algorithms: &ConfiguredAlgorithms) {
    if algorithms.acknowledge_widening.is_some()
        && matches!(err, MirrorError::WideningNotAcknowledged { .. })
    {
        tracing::warn!(
            alert = "signature_algorithm.widening_acknowledged",
            signature_algorithms = %algorithms.policy,
            "{ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR} is set, but it does not match the widening \
             this start needs, so it was ignored and the start is refused"
        );
    }
}

/// One WARN per flagged key with the number of enabled keyset versions,
/// operator credentials and checkers on it, one WARN
/// `signature_algorithm.blocked` per blocked key with the same counts, and
/// one more per state for stored keysets that could not be read. `None` is
/// a count that ran out of time. A count that failed is a WARN of its own
/// per state, under that state's alert, before the per-key lines, which
/// then leave its numbers out. When both failed, each blocked key's WARN
/// still comes, without numbers (what a block refuses does not depend on
/// them), and the flagged keys' do not.
fn log_flagged_counts(
    policy: &AlgorithmPolicy,
    versions: Option<Result<PolicyKeyCounts, RegistryError>>,
    identities: Option<Result<IdentityKeyCounts, RegistryError>>,
) {
    let flagged = policy.keys_in(AlgorithmState::Flagged);
    let blocked = policy.keys_in(AlgorithmState::Blocked);
    let states = counted_states(policy);
    let versions = counted_or_warn(versions, "keyset versions", &states);
    let identities = counted_or_warn(identities, "operator credentials and checkers", &states);
    for key in blocked {
        tracing::warn!(
            alert = BLOCKED_ALERT,
            surface = "start",
            key = %key,
            keyset_versions = versions.as_ref().map(|counts| counts.versions_on(key)),
            admin_credentials = identities
                .as_ref()
                .map(|counts| counts.admin_credentials_on(key)),
            checkers = identities.as_ref().map(|counts| counts.checkers_on(key)),
            "{SIGNATURE_ALGORITHMS_VAR} blocks {key}: a new use is refused, and every admin \
             request of an operator credential on it is refused (401), and a WARN \
             {LOCKOUT_ALERT} follows if no security_admin is left; checkers and keyset \
             versions on it are not refused for their existing use (their verification is not \
             built)"
        );
    }
    if versions.is_none() && identities.is_none() {
        return;
    }
    for key in flagged {
        tracing::warn!(
            alert = FLAGGED_ALERT,
            surface = "start",
            key = %key,
            keyset_versions = versions.as_ref().map(|counts| counts.versions_on(key)),
            admin_credentials = identities
                .as_ref()
                .map(|counts| counts.admin_credentials_on(key)),
            checkers = identities.as_ref().map(|counts| counts.checkers_on(key)),
            "{SIGNATURE_ALGORITHMS_VAR} flags {key}; enabled keyset versions, operator \
             credentials and checkers on it stay enabled and verify"
        );
    }
    if let Some(counts) = &versions
        && counts.unreadable > 0
    {
        for state in &states {
            tracing::warn!(
                alert = state.alert,
                surface = "start",
                unreadable_keyset_versions = counts.unreadable,
                "some enabled keyset versions could not be read to count their keys"
            );
        }
    }
}

/// The alert of the start's lockout WARN.
const LOCKOUT_ALERT: &str = "signature_algorithm.security_admin_lockout";

/// The WARN `signature_algorithm.security_admin_lockout` of a start with a
/// blocked key, after the mirror committed it: when bootstrap is closed and
/// no instance `security_admin` is left who can sign in (an active one with
/// an enabled credential on a key that is not blocked, as the narrowing
/// writes' last-admin guard counts), it names the lockout and the ways
/// out: a recovery restore always, a start that moves a key out of
/// `blocked` only while an active `security_admin` still has an enabled
/// credential on it (with none active at all, a restore is the only way
/// out). `lockout` is [`registry::security_admin_lockout`]'s answer, `None`
/// when it ran out of time. A check that failed or ran out of time is a
/// WARN of the same alert, never a refusal; no line when a usable
/// `security_admin` is left or bootstrap is still open.
fn log_security_admin_lockout(
    policy: &AlgorithmPolicy,
    lockout: Option<Result<bool, RegistryError>>,
) {
    match lockout {
        Some(Ok(false)) => {}
        Some(Ok(true)) => {
            let blocked = policy
                .keys_in(AlgorithmState::Blocked)
                .into_iter()
                .map(PolicyKey::name)
                .collect::<Vec<_>>()
                .join(",");
            tracing::warn!(
                alert = LOCKOUT_ALERT,
                surface = "start",
                blocked_keys = %blocked,
                "{SIGNATURE_ALGORITHMS_VAR} leaves no active security_admin with an enabled \
                 credential on a key that is not blocked: no security_admin can sign in to the \
                 admin API. A recovery restore with a replacement key on an allowed algorithm \
                 ends this. A start whose {SIGNATURE_ALGORITHMS_VAR} moves a key out of blocked, \
                 with the {ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR} that start prints, ends it only \
                 if an active security_admin still has an enabled credential on that key; with \
                 none, the restore is the only way out"
            );
        }
        Some(Err(err)) => {
            tracing::warn!(
                alert = LOCKOUT_ALERT,
                surface = "start",
                "whether a security_admin can still sign in under the blocked keys could not be \
                 checked: {err}"
            );
        }
        None => {
            tracing::warn!(
                alert = LOCKOUT_ALERT,
                surface = "start",
                "whether a security_admin can still sign in under the blocked keys was not \
                 checked within twice {}",
                persistence::ACQUIRE_TIMEOUT_VAR
            );
        }
    }
}

/// A state the start counts objects on: the alert of its lines and the
/// words of a count's WARN when it fails.
#[derive(Debug, Clone, Copy)]
struct CountedState {
    alert: &'static str,
    words: &'static str,
}

/// The flagged keys' lines.
const FLAGGED_COUNT: CountedState = CountedState {
    alert: FLAGGED_ALERT,
    words: "flagged keys",
};

/// The blocked keys' lines.
const BLOCKED_COUNT: CountedState = CountedState {
    alert: BLOCKED_ALERT,
    words: "blocked keys",
};

/// The states of `policy` that hold a key, flagged first: each count's
/// failure and the unreadable keysets are one WARN per state, under its own
/// alert, so a policy with both a flagged and a blocked key tells both.
fn counted_states(policy: &AlgorithmPolicy) -> Vec<CountedState> {
    [
        (AlgorithmState::Flagged, FLAGGED_COUNT),
        (AlgorithmState::Blocked, BLOCKED_COUNT),
    ]
    .into_iter()
    .filter(|(state, _)| !policy.keys_in(*state).is_empty())
    .map(|(_, counted)| counted)
    .collect()
}

/// The counts of one of the start's counts of objects on flagged or blocked
/// keys, or `None` after its WARN, one per state of `states`: `what` (the
/// objects counted) could not be counted, or were not counted in time
/// (`counted` is `None`).
fn counted_or_warn<T>(
    counted: Option<Result<T, RegistryError>>,
    what: &str,
    states: &[CountedState],
) -> Option<T> {
    match counted {
        Some(Ok(counts)) => Some(counts),
        Some(Err(err)) => {
            for state in states {
                tracing::warn!(
                    alert = state.alert,
                    "the {what} on {} could not be counted: {err}",
                    state.words
                );
            }
            None
        }
        None => {
            for state in states {
                tracing::warn!(
                    alert = state.alert,
                    "the {what} on {} were not counted within twice {}",
                    state.words,
                    persistence::ACQUIRE_TIMEOUT_VAR
                );
            }
            None
        }
    }
}

/// The variable of the address the server listens on.
const ADDR_VAR: &str = "SKYOAUTH_ADDR";
const SIGNING_KEY_DIR_VAR: &str = "SKYOAUTH_SIGNING_KEY_DIR";

/// The addresses `SKYOAUTH_ADDR` names (default `127.0.0.1:8080`), resolved
/// as the listener's bind resolves them, so an address that does not parse
/// refuses the start before the server connects. A value that is not UTF-8
/// is refused too, never replaced by the default nor read lossily, and the
/// error does not repeat it.
async fn listen_addr() -> Result<Vec<SocketAddr>, String> {
    let addr = match std::env::var_os(ADDR_VAR) {
        None => "127.0.0.1:8080".to_owned(),
        Some(addr) => addr
            .into_string()
            .map_err(|_| format!("{ADDR_VAR} is not UTF-8"))?,
    };
    let invalid = |reason: &dyn std::fmt::Display| {
        format!("{ADDR_VAR} is not an address to listen on: {reason}")
    };
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(addr.as_str())
        .await
        .map_err(|err| invalid(&err))?
        .collect();
    if addrs.is_empty() {
        return Err(invalid(&"it resolves to no address"));
    }
    Ok(addrs)
}

/// Serves on `listener`, bound before the mirror, until `shutdown`.
async fn listen(
    listener: TcpListener,
    app: axum::Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    tracing::info!(addr = %listener.local_addr()?, "listening");
    skyoauth_service::public_http::serve(listener, app, shutdown).await;
    Ok(())
}

/// Applies pending migrations. This is the only path that changes the
/// schema; the server does not migrate on start.
///
/// With the migrate URL set, the runtime role is checked before migrating
/// and granted its privileges after; without it, `migrate` runs as the one
/// role of the deployment and grants nothing ([`MigrateConfig`]).
async fn migrate() -> Result<(), String> {
    let config = MigrateConfig::from_env().map_err(|err| err.to_string())?;
    let runtime_role = config.runtime_role();
    if runtime_role.is_none() {
        tracing::warn!(
            "{MIGRATE_URL_VAR} is not set: migrating with SKYOAUTH_DATABASE_URL and \
             granting nothing; the deployment has one database role, so the guard \
             triggers are a tripwire only"
        );
    }
    tracing::info!(database = ?config.database(), "connecting");
    let pool = persistence::connect(config.database())
        .await
        .map_err(|err| format!("cannot connect to the database: {err}"))?;
    let result = migrate_and_grant(&pool, runtime_role, config.exchange_role()).await;
    pool.close().await;
    result?;
    let version = persistence::MIGRATOR.iter().map(|m| m.version).max();
    tracing::info!(version, "database schema is up to date");
    Ok(())
}

async fn migrate_and_grant(
    pool: &persistence::PgPool,
    runtime_role: Option<&str>,
    exchange_role: Option<&str>,
) -> Result<(), String> {
    if let Some(role) = runtime_role {
        persistence::check_runtime_role(pool, role)
            .await
            .map_err(|err| err.to_string())?;
        if let Some(exchange) = exchange_role {
            persistence::check_exchange_role(pool, exchange, role)
                .await
                .map_err(|err| err.to_string())?;
        }
    }
    persistence::migrate(pool)
        .await
        .map_err(|err| format!("migration failed: {err}"))?;
    if let Some(role) = runtime_role {
        persistence::apply_runtime_privileges_beside(pool, role, exchange_role)
            .await
            .map_err(|err| format!("granting the runtime role its privileges failed: {err}"))?;
        tracing::info!(runtime_role = role, "runtime role privileges applied");
        if let Some(exchange) = exchange_role {
            persistence::apply_exchange_privileges(pool, exchange, role)
                .await
                .map_err(|err| {
                    format!("granting the exchange role its privileges failed: {err}")
                })?;
            tracing::info!(exchange_role = exchange, "exchange role privileges applied");
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::time::Duration;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{oneshot, watch},
        time::{Instant, timeout},
    };

    use super::{listen, stopped, until_stopped};

    /// A sibling task that ends while an HTTP client holds a partly sent
    /// head fails the server, which exits after the drain's 10 s grace.
    #[tokio::test]
    async fn a_stalled_http_client_does_not_hold_a_sibling_failure() {
        let (result, local_joined, admin_joined) =
            end_with_a_stalled_http_client(Cause::LocalTask).await;
        assert_eq!(
            result,
            Err("the server stopped: the deployment-local socket stopped serving".to_owned())
        );
        assert!(local_joined && !admin_joined);
    }

    /// The stop signal, with the same client, returns after the same grace
    /// and leaves the sibling tasks to be joined.
    #[tokio::test]
    async fn a_stalled_http_client_does_not_hold_the_stop_signal() {
        let (result, local_joined, admin_joined) =
            end_with_a_stalled_http_client(Cause::Signal).await;
        assert_eq!(result, Ok(()));
        assert!(!local_joined && !admin_joined);
    }

    /// What ends the server in [`end_with_a_stalled_http_client`].
    enum Cause {
        LocalTask,
        Signal,
    }

    /// Runs [`until_stopped`] while an HTTP client holds a partly sent head,
    /// ends it by `cause` and checks that it returns after the 10 s grace.
    async fn end_with_a_stalled_http_client(cause: Cause) -> (Result<(), String>, bool, bool) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, _) = watch::channel(());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let http = listen(listener, skyoauth_service::app(pool), stopped(&stop));
        let (end, ended) = oneshot::channel::<()>();
        let mut local_task = tokio::spawn(async {
            let _ = ended.await;
        });
        let (signal, signalled) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let shutdown = async {
                let _ = signalled.await;
            };
            until_stopped(http, shutdown, &mut local_task, &mut None, stop).await
        });
        let mut stalled = TcpStream::connect(addr).await.unwrap();
        stalled
            .write_all(b"GET /healthz HTTP/1.1\r\n")
            .await
            .unwrap();
        // A later connection answered: the stalled one has been accepted.
        let mut other = TcpStream::connect(addr).await.unwrap();
        other
            .write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut status = [0; 12];
        timeout(Duration::from_secs(20), other.read_exact(&mut status))
            .await
            .expect("an answer")
            .unwrap();
        assert_eq!(&status, b"HTTP/1.1 200");

        let asked = Instant::now();
        // The sender of the other cause stays open until the server returned.
        let _open = match cause {
            Cause::LocalTask => {
                end.send(()).unwrap();
                signal
            }
            Cause::Signal => {
                signal.send(()).unwrap();
                end
            }
        };
        let returned = timeout(Duration::from_secs(30), server)
            .await
            .expect("the server exits")
            .unwrap();
        let waited = asked.elapsed();
        assert!(
            waited >= Duration::from_secs(9) && waited < Duration::from_secs(13),
            "{waited:?}"
        );
        returned
    }
}
