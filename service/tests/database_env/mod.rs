//! The database settings a child `skyoauth-service` must not inherit from
//! the test process, for the tests that run the binary.

use std::process::Command;

/// The database settings that a child would otherwise inherit from the
/// test process: `migrate` connects with `SKYOAUTH_DATABASE_MIGRATE_URL` in
/// preference to `SKYOAUTH_DATABASE_URL` (with its runtime role, it would
/// also grant privileges), and sqlx reads the `PG*` variables for what the
/// URL leaves out (`PGHOSTADDR` changes the address it dials; the client
/// certificate and key files are read before the ClientHello in every TLS
/// mode, the root certificate file under `verify-ca` and `verify-full`).
pub const DATABASE_SETTINGS: [&str; 21] = [
    "SKYOAUTH_DATABASE_URL",
    "SKYOAUTH_DATABASE_MIGRATE_URL",
    "SKYOAUTH_DATABASE_RUNTIME_ROLE",
    "SKYOAUTH_DATABASE_EXCHANGE_URL",
    "SKYOAUTH_DATABASE_EXCHANGE_ROLE",
    "SKYOAUTH_DATABASE_EXCHANGE_MAX_CONNECTIONS",
    "SKYOAUTH_DATABASE_MAX_CONNECTIONS",
    "SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS",
    "PGHOST",
    "PGHOSTADDR",
    "PGPORT",
    "PGUSER",
    "PGPASSWORD",
    "PGPASSFILE",
    "PGDATABASE",
    "PGSSLMODE",
    "PGSSLROOTCERT",
    "PGSSLCERT",
    "PGSSLKEY",
    "PGAPPNAME",
    "PGOPTIONS",
];

/// Removes every [`DATABASE_SETTINGS`] variable from `command`'s
/// environment, inherited or set on `command` before this call, so that
/// only what a test sets afterwards reaches the child.
pub fn remove_database_settings(command: &mut Command) -> &mut Command {
    for var in DATABASE_SETTINGS {
        command.env_remove(var);
    }
    command
}
