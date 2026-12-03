use std::{net::SocketAddr, process::ExitCode, time::SystemTime};

use skyoauth_service::{
    audit_sink::{self, MirroredDigest, SinkConfig, SinkTask},
    ids::RandomIds,
    persistence::{
        self, DatabaseConfig, MIGRATE_URL_VAR, MigrateConfig,
        registry::mirror::{self, Deployment, MirrorOutcome, MirroredSink},
    },
};
use tokio::{net::TcpListener, signal, sync::oneshot};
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
                or false, default false) and the audit sink's
                configuration digest into the instance security policy
                row before it listens; with $SKYOAUTH_AUDIT_SINK_ENDPOINT set,
                validates the audit sink in the background and forwards
                the audit events to it (a partial or invalid sink
                configuration alerts and forwards nothing; the server
                still serves)
  migrate       apply pending database migrations, then exit: with
                $SKYOAUTH_DATABASE_MIGRATE_URL, and then grant the runtime
                role $SKYOAUTH_DATABASE_RUNTIME_ROLE its privileges; without
                it, with $SKYOAUTH_DATABASE_URL, granting nothing";

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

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

/// Runs the start checks on the runtime URL, then serves until a stop
/// signal. A refusal is an error, so the process exits 1, before the
/// listener is bound. `SKYOAUTH_ADDR` is read with the rest of the
/// configuration, before the server connects, so an address that does not
/// parse refuses the start then.
///
/// After the checks it binds the listener, so an address it cannot listen
/// on (one in use, say) refuses the start (exit 1) before anything is
/// written; it then reads the audit sink's configuration once and
/// mirrors the deployment configuration, `SKYOAUTH_SINGLE_ACTOR_MODE` and
/// the sink's digest (none for a partial or invalid configuration), into
/// the instance security policy row ([`mirror::sync`], one transaction as
/// the runtime role, inserting the row if there is none), and only after
/// the mirror committed does it accept connections. A bound listener
/// serves nothing: connections wait in its backlog until then, and are
/// closed with it if the start is refused. A mirror that fails refuses the
/// start (exit 1, fail
/// closed: the row would not reflect the deployment); a changed row is a
/// WARN naming the columns, never a digest. A sink configuration with no
/// sink variable is an INFO line. A partial or invalid one never stops the
/// server (IR-053; A19): a [`SinkTask::config_error`] task forwards nothing and raises
/// `audit_sink.config_invalid`, naming the variable, at once and every 60
/// seconds. A configured sink gets a [`SinkTask`] on a handle of the
/// runtime pool, spawned before the listener serves: it validates the sink
/// in the background (a failure alerts and is retried; it never stops the
/// server) and then forwards. The stop signal ends the task and the
/// listener together; the server waits for the task, within its bound, so
/// the forwarder releases its lease before the pool closes.
///
/// The signal handlers are installed first, so a stop signal that arrives
/// while the server connects or runs the checks (which can wait on a lock,
/// up to the acquire timeout) is not lost, also when the server runs as
/// PID 1, which has no default action for SIGTERM: the server then closes
/// its pool and exits 0 without serving.
async fn serve() -> Result<(), String> {
    let mut shutdown = Box::pin(shutdown_signal().map_err(|err| err.to_string())?);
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
    let addr = listen_addr().await?;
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
    for notice in &start.notices {
        tracing::warn!("{notice}");
    }
    tracing::info!(schema = %start.schema, "start checks passed");
    let pool = runtime.into_pool();
    // Bound before the mirror, served only after it: a start that cannot
    // listen writes nothing to the policy row.
    let listener = match TcpListener::bind(&addr[..]).await {
        Ok(listener) => listener,
        Err(err) => {
            pool.close().await;
            return Err(format!(
                "the server refuses to start: it cannot listen on {ADDR_VAR}: {err}"
            ));
        }
    };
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
            mirror::sync(&pool, &deployment, &ids, SystemTime::now(), bound),
        ) => Some(mirrored),
        () = &mut shutdown => None,
    };
    let outcome = match mirrored {
        Some(Ok(Ok(outcome))) => outcome,
        Some(Ok(Err(err))) => {
            pool.close().await;
            return Err(refused_by_mirror(&err.to_string()));
        }
        Some(Err(_)) => {
            pool.close().await;
            return Err(refused_by_mirror(&format!(
                "the policy mirror did not finish within twice {}",
                persistence::ACQUIRE_TIMEOUT_VAR
            )));
        }
        None => {
            tracing::info!("stop signal received during the policy mirror; not serving");
            pool.close().await;
            return Ok(());
        }
    };
    log_mirror(&outcome, &deployment);
    let mirrored_digest = if outcome.created || outcome.digest_changed {
        MirroredDigest::Changed
    } else {
        MirroredDigest::Unchanged
    };
    // One stop signal for the listener and the sink task. The sender is
    // dropped with the listener's future, so the task also stops when the
    // listener fails or ends without a signal.
    let (stop, stopped) = oneshot::channel::<()>();
    let signal = async move {
        shutdown.await;
        let _ = stop.send(());
    };
    let stopped = async move {
        let _ = stopped.await;
    };
    let sink_task = match sink_config {
        Ok(None) => {
            tracing::info!(
                "no audit sink is configured ({} is not set); audit events are not forwarded",
                audit_sink::ENDPOINT_VAR
            );
            None
        }
        // Never a refusal (IR-053; A19): the task alerts, naming the
        // variable, and forwards nothing; the server serves.
        Err(err) => Some(SinkTask::config_error(err, stopped)),
        Ok(Some(sink)) => match SinkTask::spawn(pool.clone(), sink, mirrored_digest, stopped) {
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
        },
    };
    // The pool stays open while serving; the app takes no state yet.
    let result = listen(listener, signal)
        .await
        .map_err(|err| err.to_string());
    if let Some(task) = sink_task {
        task.wait().await;
    }
    pool.close().await;
    result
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
fn log_mirror(outcome: &MirrorOutcome, deployment: &Deployment) {
    let sink = match deployment.sink {
        MirroredSink::Absent => "absent",
        MirroredSink::Configured { .. } => "configured",
    };
    if outcome.created {
        tracing::info!(
            instance_id = %outcome.instance_id,
            single_actor_mode = deployment.single_actor_mode,
            sink,
            "instance security policy row created from the deployment configuration"
        );
        return;
    }
    let changed = outcome.changed_columns();
    if changed.is_empty() {
        tracing::info!(
            revision = outcome.revision,
            "instance security policy row matches the deployment configuration"
        );
    } else {
        tracing::warn!(
            alert = "policy_mirror.changed",
            columns = %changed.join(","),
            single_actor_mode = deployment.single_actor_mode,
            sink,
            revision = outcome.revision,
            "the deployment configuration differed from the instance security policy row; \
             the row now mirrors it, at the same revision"
        );
    }
}

/// The variable of the address the server listens on.
const ADDR_VAR: &str = "SKYOAUTH_ADDR";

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
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    tracing::info!(addr = %listener.local_addr()?, "listening");
    axum::serve(listener, skyoauth_service::app())
        .with_graceful_shutdown(shutdown)
        .await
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
    let result = migrate_and_grant(&pool, runtime_role).await;
    pool.close().await;
    result?;
    let version = persistence::MIGRATOR.iter().map(|m| m.version).max();
    tracing::info!(version, "database schema is up to date");
    Ok(())
}

async fn migrate_and_grant(
    pool: &persistence::PgPool,
    runtime_role: Option<&str>,
) -> Result<(), String> {
    if let Some(role) = runtime_role {
        persistence::check_runtime_role(pool, role)
            .await
            .map_err(|err| err.to_string())?;
    }
    persistence::migrate(pool)
        .await
        .map_err(|err| format!("migration failed: {err}"))?;
    if let Some(role) = runtime_role {
        persistence::apply_runtime_privileges(pool, role)
            .await
            .map_err(|err| format!("granting the runtime role its privileges failed: {err}"))?;
        tracing::info!(runtime_role = role, "runtime role privileges applied");
    }
    Ok(())
}
