use std::process::ExitCode;

use skyoauth_service::{
    audit_sink::{self, SinkConfig, SinkTask},
    persistence::{self, DatabaseConfig, MIGRATE_URL_VAR, MigrateConfig},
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
                privileges); with $SKYOAUTH_AUDIT_SINK_ENDPOINT set,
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
/// listener is bound.
///
/// After the checks it reads the audit sink's configuration: none is an
/// INFO line. A partial or invalid one never stops the server (IR-053;
/// A19): a [`SinkTask::config_error`] task forwards nothing and raises
/// `audit_sink.config_invalid`, naming the variable, at once and every 60
/// seconds. A configured sink gets a [`SinkTask`] on a handle of the
/// runtime pool, spawned before the listener binds: it validates the sink
/// in the background (a failure alerts and is retried; it never stops the
/// server) and then forwards. The stop signal ends the task and the
/// listener together; the server waits for the task, within its bound, so
/// the forwarder releases its lease before the pool closes.
///
/// The signal handlers are installed first, so a stop signal that arrives
/// while the server connects or runs the checks (which can wait on a lock,
/// up to the acquire timeout) is not lost, also when the server runs as
/// PID 1, which has no default action for SIGTERM: the server then closes
/// its pool and exits 0 without binding.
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
    let sink_task = match SinkConfig::from_env() {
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
        Ok(Some(sink)) => match SinkTask::spawn(pool.clone(), sink, stopped) {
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
    let result = listen(signal).await.map_err(|err| err.to_string());
    if let Some(task) = sink_task {
        task.wait().await;
    }
    pool.close().await;
    result
}

async fn listen(shutdown: impl Future<Output = ()> + Send + 'static) -> std::io::Result<()> {
    let addr = std::env::var("SKYOAUTH_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let listener = TcpListener::bind(&addr).await?;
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
