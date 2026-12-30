//! The server's tokio runtime (`docs/proposals/s7-admin-listener.md`,
//! section 2(a)), built explicitly so that its blocking pool's size is
//! pinned here, not left to `#[tokio::main]`'s defaults. The binary's
//! `main` builds it with [`server_runtime`] and runs the server on it.
//!
//! The blocking pool carries Stage A ([`VALIDATION_WORKERS`]) and the
//! in-transaction parses ([`IN_TRANSACTION_WORKERS`]) of
//! [`crate::trust::keyset`], which the approve's `prepare_approval` shares
//! for a keyset create's projection, plus sqlx's host lookups and file
//! reads (that module's docs, "Cost"): at most one host lookup per
//! concurrent connect (inferred), so in steady state at most the pool's
//! `SKYOAUTH_DATABASE_MAX_CONNECTIONS`, which is at most 100, and the
//! [`JWKS_POOL_SIZE`](crate::JWKS_POOL_SIZE) of the JWKS's pool. The unit
//! test `the_server_runtime_pins_its_blocking_threads` checks that
//! [`SERVER_MAX_BLOCKING_THREADS`] holds all of them with a reserve of 64
//! spare threads. That reserve is a steady-state estimate, not a
//! guarantee: sqlx can release a connection slot when a connect times out
//! while the operating system's resolver is still running on the blocking
//! pool, so overlapping lookups can exceed one per slot. The ceiling is
//! headroom, not a proof; a hard reserve would have to track every
//! outstanding lookup to completion.
//!
//! [`VALIDATION_WORKERS`]: crate::trust::keyset::VALIDATION_WORKERS
//! [`IN_TRANSACTION_WORKERS`]: crate::trust::keyset::IN_TRANSACTION_WORKERS

use std::io;

use tokio::runtime::{Builder, Runtime};

/// The most threads of the server runtime's blocking pool: tokio's
/// default, 512, kept, but set explicitly by [`server_runtime`].
pub const SERVER_MAX_BLOCKING_THREADS: usize = 512;

/// The server's runtime: tokio's multi-thread scheduler with every driver
/// enabled (I/O and time), as `#[tokio::main]` builds it, and at most
/// [`SERVER_MAX_BLOCKING_THREADS`] blocking threads. An error is a driver
/// that cannot be created (the I/O driver's epoll or eventfd, say); a
/// worker thread that cannot be spawned still panics inside tokio.
pub fn server_runtime() -> io::Result<Runtime> {
    Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(SERVER_MAX_BLOCKING_THREADS)
        .build()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::runtime::{Handle, RuntimeFlavor};

    use super::*;
    use crate::persistence::MAX_CONNECTIONS;
    use crate::trust::keyset::{IN_TRANSACTION_WORKERS, VALIDATION_WORKERS};

    /// The blocking threads left over for other blocking work (file reads
    /// among them), past the bounded pools and one host lookup per
    /// database connection (the S7 design note, section 4(a)).
    const BLOCKING_RESERVE: usize = 64;

    /// The server runtime's blocking pool holds both bounded parse pools,
    /// one host lookup for each of the most database connections the
    /// configuration accepts, and [`BLOCKING_RESERVE`].
    #[test]
    fn the_server_runtime_pins_its_blocking_threads() {
        assert_eq!(SERVER_MAX_BLOCKING_THREADS, 512);
        // The server's pool and the JWKS's own.
        let lookups = usize::try_from(*MAX_CONNECTIONS.end() + crate::JWKS_POOL_SIZE).unwrap();
        let needed = VALIDATION_WORKERS + IN_TRANSACTION_WORKERS + lookups + BLOCKING_RESERVE;
        assert!(
            SERVER_MAX_BLOCKING_THREADS >= needed,
            "{SERVER_MAX_BLOCKING_THREADS} < {needed}"
        );
    }

    /// The built runtime runs: a multi-thread scheduler whose blocking
    /// pool, timer and I/O driver all work.
    #[test]
    fn the_server_runtime_runs_blocking_work() {
        let runtime = server_runtime().unwrap();
        let (flavor, value) = runtime.block_on(async {
            tokio::time::sleep(Duration::from_millis(1)).await;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            drop(listener);
            let value = tokio::task::spawn_blocking(|| 1_u8).await.unwrap();
            (Handle::current().runtime_flavor(), value)
        });
        assert_eq!(flavor, RuntimeFlavor::MultiThread);
        assert_eq!(value, 1);
    }
}
