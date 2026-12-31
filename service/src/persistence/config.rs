//! Validated database configuration, and the deployment's
//! `single_actor_mode` ([`SINGLE_ACTOR_MODE_VAR`]) and signature algorithm
//! policy ([`SIGNATURE_ALGORITHMS_VAR`], with its widening acknowledgement
//! [`ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR`]), which the server mirrors into
//! the policy row at start.

use std::{ffi::OsString, fmt, net::IpAddr, ops::RangeInclusive, str::FromStr, time::Duration};

use sqlx::postgres::{PgConnectOptions, PgSslMode};

use crate::algorithm_policy::{AlgorithmPolicy, NothingUsable, PolicyTextError};

/// Environment variable holding the PostgreSQL connection URL of the runtime
/// role, which the server will use. `migrate` falls back to it, as the one
/// role of the deployment, when [`MIGRATE_URL_VAR`] is unset or empty.
pub const DATABASE_URL_VAR: &str = "SKYOAUTH_DATABASE_URL";
/// Environment variable holding the PostgreSQL connection URL of the migrate
/// role, the owner of the schema. Read by `migrate` only.
pub const MIGRATE_URL_VAR: &str = "SKYOAUTH_DATABASE_MIGRATE_URL";
/// Environment variable naming the runtime group role that `migrate` grants
/// the runtime privileges to. Read by `migrate` only, and required, with no
/// default, whenever [`MIGRATE_URL_VAR`] is set.
pub const RUNTIME_ROLE_VAR: &str = "SKYOAUTH_DATABASE_RUNTIME_ROLE";
/// Environment variable holding the maximum pool size (default 10).
pub const MAX_CONNECTIONS_VAR: &str = "SKYOAUTH_DATABASE_MAX_CONNECTIONS";
/// Environment variable holding the connection URL of the exchange role,
/// which a token-issuing replica connects with besides the runtime URL.
pub const EXCHANGE_URL_VAR: &str = "SKYOAUTH_DATABASE_EXCHANGE_URL";
/// Environment variable naming the exchange group role that `migrate`
/// grants the exchange privileges to, when [`MIGRATE_URL_VAR`] is set; unset,
/// no exchange role is granted anything. The server reads it too: the role's
/// writes that the exchange grants file lists (its inserts and lock-only
/// updates) are then expected, on a replica that issues no token as well.
pub const EXCHANGE_ROLE_VAR: &str = "SKYOAUTH_DATABASE_EXCHANGE_ROLE";
/// Environment variable holding the maximum size of the exchange pool
/// (default 10).
pub const EXCHANGE_MAX_CONNECTIONS_VAR: &str = "SKYOAUTH_DATABASE_EXCHANGE_MAX_CONNECTIONS";
/// Environment variable holding the connection acquire timeout in seconds
/// (default 10).
pub const ACQUIRE_TIMEOUT_VAR: &str = "SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS";
/// Environment variable holding the deployment's `single_actor_mode`
/// (identity-registry IR-053): exactly `true` or `false`; unset or empty is
/// `false`. A security-posture switch: `true` lets one actor who holds
/// `security_admin` apply a gated write at once, with no second approver.
/// The server reads it at start ([`single_actor_mode_from_env`]) and
/// mirrors it into the instance security policy row; it is never written
/// online (`docs/proposals/mirror-revision-rule.md`).
pub const SINGLE_ACTOR_MODE_VAR: &str = "SKYOAUTH_SINGLE_ACTOR_MODE";
/// Environment variable holding the deployment's signature algorithm
/// policy (`docs/proposals/signature-algorithm-policy.md`, section 3): a
/// comma-separated list of `key=state`, such as `p256=flagged` or
/// `p256=flagged,rsa2048=refused` ([`AlgorithmPolicy::parse_setting`]);
/// unset or empty is every key `allowed`. The server reads it at start
/// ([`signature_algorithms_from_env`]) and mirrors it into the instance
/// security policy row; it is never written online.
pub const SIGNATURE_ALGORITHMS_VAR: &str = "SKYOAUTH_SIGNATURE_ALGORITHMS";
/// Environment variable holding the acknowledgement of one widening of the
/// signature algorithm policy (W1; the user, 2026-12-04, U3):
/// `<event>;<from>;<to>` ([`crate::algorithm_policy::acknowledgement`]).
/// Read at start ([`acknowledge_algorithms_widening_from_env`]); a start
/// that widens a key against the row is refused unless it names exactly
/// that transition, and any other value is logged and ignored.
pub const ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR: &str =
    "SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING";

/// The values `SKYOAUTH_DATABASE_MAX_CONNECTIONS` accepts (the server
/// runtime's sizing test reads its top, `crate::runtime`).
pub(crate) const MAX_CONNECTIONS: RangeInclusive<u32> = 1..=100;
const ACQUIRE_TIMEOUT_SECS: RangeInclusive<u32> = 1..=300;

/// The query keys sqlx 0.9.1 acts on (`PgConnectOptions::parse_from_url` in
/// `sqlx-postgres/src/options/parse.rs`), besides the `options[NAME]` form.
/// sqlx logs any other key with its value as an "unrecognized connect
/// parameter", so [`DatabaseConfig::from_lookup`] rejects it before sqlx
/// sees the URL. libpq parameters that sqlx ignores, such as
/// `connect_timeout` or `target_session_attrs`, are rejected as well.
pub const QUERY_KEYS: [&str; 18] = [
    "sslmode",
    "ssl-mode",
    "sslrootcert",
    "ssl-root-cert",
    "ssl-ca",
    "sslcert",
    "ssl-cert",
    "sslkey",
    "ssl-key",
    "statement-cache-capacity",
    "host",
    "hostaddr",
    "port",
    "dbname",
    "user",
    "password",
    "application_name",
    "options",
];

/// PostgreSQL connection settings with a bounded pool size and acquire
/// timeout.
///
/// # TLS
///
/// A URL that sets `sslmode` is used as written. Without `sslmode`, a remote
/// host gets `verify-full` and a loopback or Unix-socket host gets sqlx's
/// `prefer`. The ambient `PGSSLMODE` variable is ignored in both cases, so a
/// stray environment value cannot weaken the default. An explicit mode weaker
/// than `verify-full` for a remote host is accepted, with a WARN log. The
/// certificate is checked against the public (webpki) roots; a private CA
/// needs `sslrootcert=<path>` in the URL.
///
/// "Remote" is judged on the address sqlx will dial: a `hostaddr` (from the
/// URL or [`DatabaseConfig::new`]'s argument, else `PGHOSTADDR`) when one is
/// set, otherwise the host name. A loopback host name paired with a
/// non-loopback `hostaddr` is therefore remote. sqlx's `sslmode=allow` never
/// negotiates TLS (it connects in plaintext, like `disable`).
///
/// # URL checks
///
/// [`DatabaseConfig::from_lookup`] rejects, before sqlx parses it, a URL with
/// an unencoded `@`, `/`, `?` or `#` in the user name or password, an
/// unencoded `@` or `/` in the database name, or an unencoded `@` or `?`
/// anywhere after the host. Such a URL splits in the wrong place, and sqlx
/// would then log part of the password as an unrecognized query parameter or
/// keep it as the database name (which `Debug` prints). Percent-encode these
/// characters (`@` as `%40`, `/` as `%2F`, `?` as `%3F`, `#` as `%23`).
///
/// That protects a password in the user-info part (`user:password@`). A
/// `password` query parameter is a value like any other, so the query is
/// checked too, as sqlx reads it (keys percent-decoded). The URL is rejected
/// when it has a `#` fragment (which would silently drop the query
/// parameters after it), when a query key is not one sqlx acts on (sqlx
/// logs such a key with its value; see [`QUERY_KEYS`]), or when the user or
/// database name it sets contains a `?` (a `?` typed for `&`). The error
/// never repeats any part of the URL, not even the rejected key. Still
/// undetectable: an unencoded `&` in a query `password` value followed by
/// a supported key, as in `?password=a&user=b`, which sets the user name
/// to `b`. Percent-encode `&` in query values as `%26`.
///
/// sqlx still reads the other `PG*` variables (`PGHOST`, `PGPORT`, `PGUSER`,
/// `PGPASSWORD`, `PGDATABASE`, `PGSSLROOTCERT`, `PGSSLCERT`, `PGSSLKEY`,
/// `PGOPTIONS`, `PGAPPNAME`, `PGHOSTADDR`) for settings the URL does not
/// carry. Set what matters in the URL. They apply to every URL of the
/// process alike, which is why [`MigrateConfig`] refuses `PGHOSTADDR` when
/// both URLs are set.
///
/// # Two URLs
///
/// The migrate URL ([`MIGRATE_URL_VAR`]) and the runtime URL
/// ([`DATABASE_URL_VAR`]) are each read by [`DatabaseConfig::from_lookup`],
/// which is given the variable to read: each gets the TLS default above on
/// its own, nothing written in one is inherited by the other, and a
/// [`ConfigError`] names the variable that was read.
///
/// `Debug` prints the purpose (`migrate`, `runtime` or `exchange`), host, `hostaddr`,
/// port, database, username, the SSL mode and the pool limits, never the
/// password or the URL. The parsed sqlx connect options are not exposed
/// outside the `persistence` module, because their `Debug` includes the
/// password.
#[derive(Clone)]
pub struct DatabaseConfig {
    /// What the connection is for; only `Debug` shows it.
    purpose: Purpose,
    connect: PgConnectOptions,
    /// The address sqlx dials instead of resolving the host name. Kept here
    /// because [`PgConnectOptions`] has no getter for it.
    hostaddr: Option<IpAddr>,
    max_connections: u32,
    acquire_timeout: Duration,
}

/// What a [`DatabaseConfig`] connects for, shown by its `Debug`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// The `migrate` command: the migrate role, from [`MIGRATE_URL_VAR`], or
    /// the one role of a deployment that sets only [`DATABASE_URL_VAR`].
    Migrate,
    /// The server and the other commands: the runtime URL,
    /// [`DATABASE_URL_VAR`].
    Runtime,
    /// The server's exchange pool, [`EXCHANGE_URL_VAR`].
    Exchange,
}

impl Purpose {
    /// The variable holding the pool size of this purpose.
    fn pool_size_var(self) -> &'static str {
        match self {
            Self::Migrate | Self::Runtime => MAX_CONNECTIONS_VAR,
            Self::Exchange => EXCHANGE_MAX_CONNECTIONS_VAR,
        }
    }

    /// `migrate`, `runtime` or `exchange`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Migrate => "migrate",
            Self::Runtime => "runtime",
            Self::Exchange => "exchange",
        }
    }
}

/// A configuration error. Messages name the variable that was read and
/// never include anything from a connection URL, since it may carry a
/// password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// A required variable is unset or empty.
    Missing(&'static str),
    /// The connection URL in the named variable is not a valid `postgres://`
    /// or `postgresql://` URL.
    InvalidUrl(&'static str),
    /// The connection URL in the named variable has a reserved character
    /// that must be percent-encoded, such as an `@`, `/`, `?` or `#` in the
    /// password.
    UnencodedUrlCharacter(&'static str),
    /// The connection URL in the named variable has a `#` fragment.
    UrlFragment(&'static str),
    /// The connection URL in the named variable has a query key that is not
    /// in [`QUERY_KEYS`] and not of the form `options[NAME]`.
    UnsupportedQueryParameter(&'static str),
    /// The connection URL in the named variable sets a user or database name
    /// containing `?`.
    QuestionMarkInName(&'static str),
    /// A numeric setting is not an integer within its bounds.
    OutOfRange {
        var: &'static str,
        bounds: RangeInclusive<u32>,
    },
    /// A boolean setting is neither `true` nor `false`. The value is not
    /// kept.
    NotBoolean(&'static str),
    /// [`SIGNATURE_ALGORITHMS_VAR`] is not a policy setting (a value that
    /// is not UTF-8 is [`PolicyTextError::Syntax`]). The value is not kept.
    SignatureAlgorithms(PolicyTextError),
    /// [`SIGNATURE_ALGORITHMS_VAR`] leaves a surface nothing usable.
    NothingUsable(NothingUsable),
    /// [`MIGRATE_URL_VAR`] is set but [`RUNTIME_ROLE_VAR`] is unset or empty.
    RuntimeRoleMissing,
    /// `PGHOSTADDR` is set while both [`MIGRATE_URL_VAR`] and
    /// [`DATABASE_URL_VAR`] are: it would redirect both connections.
    AmbientHostaddrWithTwoUrls,
    /// `PGHOSTADDR` is set and the server is to open its exchange pool.
    AmbientHostaddrWithExchangeUrl,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(var) => write!(f, "{var} is not set"),
            Self::InvalidUrl(var) => {
                write!(f, "{var} is not a valid postgres:// or postgresql:// URL")
            }
            Self::UnencodedUrlCharacter(var) => write!(
                f,
                "{var} has a character that must be percent-encoded: \
                 '@', '/', '?' or '#' in the user name or password, '@' or '/' in \
                 the database name, or '@' or '?' in the query or fragment (for \
                 example '@' as %40, '/' as %2F and '?' as %3F)"
            ),
            Self::UrlFragment(var) => write!(
                f,
                "{var} has a '#' fragment, which would drop the query \
                 parameters after it; percent-encode '#' as %23"
            ),
            Self::UnsupportedQueryParameter(var) => write!(
                f,
                "{var} has a query parameter that is not supported; the \
                 supported keys are {} and options[NAME] (percent-encode '&' and '#' \
                 in values as %26 and %23)",
                QUERY_KEYS.join(", ")
            ),
            Self::QuestionMarkInName(var) => write!(
                f,
                "{var} sets a user or database name containing '?', which \
                 is not supported (separate query parameters with '&')"
            ),
            Self::NotBoolean(var) => write!(f, "{var} must be true or false (lowercase)"),
            Self::SignatureAlgorithms(reason) => {
                write!(f, "{SIGNATURE_ALGORITHMS_VAR} {reason}")
            }
            Self::NothingUsable(reason) => write!(
                f,
                "{SIGNATURE_ALGORITHMS_VAR} leaves nothing usable: it {reason}"
            ),
            Self::RuntimeRoleMissing => write!(
                f,
                "{RUNTIME_ROLE_VAR} is not set; it is required, with no default, \
                 when {MIGRATE_URL_VAR} is set: it names the runtime group role \
                 that migrate grants the runtime privileges to"
            ),
            Self::AmbientHostaddrWithTwoUrls => write!(
                f,
                "PGHOSTADDR is set while both {MIGRATE_URL_VAR} and \
                 {DATABASE_URL_VAR} are set; it would redirect both connections, \
                 so unset it and put hostaddr in each URL that needs one"
            ),
            Self::AmbientHostaddrWithExchangeUrl => write!(
                f,
                "PGHOSTADDR is set while {EXCHANGE_URL_VAR} is used; it would redirect \
                 the runtime and exchange connections alike, so unset it and put \
                 hostaddr in each URL that needs one"
            ),
            Self::OutOfRange { var, bounds } => write!(
                f,
                "{var} must be an integer from {} to {}",
                bounds.start(),
                bounds.end()
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

impl DatabaseConfig {
    /// Builds a configuration from parsed connect options, enforcing the
    /// same bounds as [`DatabaseConfig::from_env`]. Its purpose is
    /// [`Purpose::Runtime`].
    ///
    /// `hostaddr` is the address to dial instead of resolving the host name.
    /// `Some` is applied to `connect`, replacing any address set there, and
    /// decides whether the target is remote.
    ///
    /// With `None`, `connect` is left as it is, so sqlx dials whatever
    /// `hostaddr` it carries: one set with [`PgConnectOptions::hostaddr`], or
    /// the `PGHOSTADDR` that [`PgConnectOptions::new`] read when the options
    /// were built (an address set on the options beats the environment, as in
    /// sqlx). The remote judgement then uses the current `PGHOSTADDR`, or the
    /// host name if that is unset, because an address set on `connect` cannot
    /// be read back ([`PgConnectOptions`] has no getter). Such an address is
    /// therefore invisible to the TLS warning and to `Debug`: pass it here
    /// instead. [`DatabaseConfig::from_lookup`], the service's path, reads the
    /// URL's own `hostaddr` and falls back to `PGHOSTADDR` only without one.
    pub fn new(
        connect: PgConnectOptions,
        hostaddr: Option<IpAddr>,
        max_connections: u32,
        acquire_timeout: Duration,
    ) -> Result<Self, ConfigError> {
        Self::with_ambient_hostaddr(
            connect,
            hostaddr,
            env_hostaddr(),
            max_connections,
            acquire_timeout,
        )
    }

    /// [`DatabaseConfig::new`] with the `PGHOSTADDR` value passed in, so
    /// tests do not depend on the environment. The ambient value is only
    /// judged, never written onto `connect`.
    fn with_ambient_hostaddr(
        connect: PgConnectOptions,
        hostaddr: Option<IpAddr>,
        ambient_hostaddr: Option<IpAddr>,
        max_connections: u32,
        acquire_timeout: Duration,
    ) -> Result<Self, ConfigError> {
        let connect = match hostaddr {
            Some(address) => connect.hostaddr(address),
            None => connect,
        };
        Self::build(
            Purpose::Runtime,
            connect,
            hostaddr.or(ambient_hostaddr),
            max_connections,
            acquire_timeout,
        )
    }

    /// `hostaddr` is the address judged to be dialed, if any: the caller has
    /// already applied it to `connect` (or sqlx did), so it is not applied
    /// here.
    fn build(
        purpose: Purpose,
        connect: PgConnectOptions,
        hostaddr: Option<IpAddr>,
        max_connections: u32,
        acquire_timeout: Duration,
    ) -> Result<Self, ConfigError> {
        if !MAX_CONNECTIONS.contains(&max_connections) {
            return Err(out_of_range(purpose.pool_size_var(), MAX_CONNECTIONS));
        }
        let (min, max) = ACQUIRE_TIMEOUT_SECS.into_inner();
        if !(Duration::from_secs(min.into())..=Duration::from_secs(max.into()))
            .contains(&acquire_timeout)
        {
            return Err(out_of_range(ACQUIRE_TIMEOUT_VAR, ACQUIRE_TIMEOUT_SECS));
        }
        if is_weaker_than_verify_full_for_remote(&connect, hostaddr) {
            tracing::warn!(
                host = connect.get_host(),
                hostaddr = hostaddr.map(tracing::field::display),
                ssl_mode = ?connect.get_ssl_mode(),
                "database TLS is weaker than verify-full for a remote host"
            );
        }
        Ok(Self {
            purpose,
            connect: connect.application_name("skyoauth-service"),
            hostaddr,
            max_connections,
            acquire_timeout,
        })
    }

    /// Reads the runtime configuration ([`DATABASE_URL_VAR`], purpose
    /// [`Purpose::Runtime`]) from the process environment: the server's.
    /// `migrate` reads [`MigrateConfig::from_env`] instead. Unlike
    /// [`MigrateConfig`], this does not refuse `PGHOSTADDR` when the
    /// migrate URL is set too: the server never reads the migrate URL, so
    /// the one `PGHOSTADDR` can redirect only the runtime connection.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(DATABASE_URL_VAR, Purpose::Runtime, |var| {
            std::env::var(var).ok()
        })
    }

    /// Reads the configuration through `lookup`, which maps a variable name
    /// to its value: the URL from `url_var`, and the pool settings. Unset or
    /// empty numeric settings take their defaults. Errors name `url_var`.
    ///
    /// `PGHOSTADDR` is read from the process environment, not through
    /// `lookup`, because that is where sqlx reads it.
    pub fn from_lookup(
        url_var: &'static str,
        purpose: Purpose,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        Self::from_lookup_with_ambient_hostaddr(url_var, purpose, lookup, env_hostaddr())
    }

    /// The exchange pool's configuration, from [`EXCHANGE_URL_VAR`]. A
    /// `PGHOSTADDR` in the process environment is refused: it would redirect
    /// this connection and the runtime one alike.
    pub fn exchange_from_env() -> Result<Self, ConfigError> {
        if std::env::var_os("PGHOSTADDR").is_some_and(|value| !value.is_empty()) {
            return Err(ConfigError::AmbientHostaddrWithExchangeUrl);
        }
        Self::from_lookup(EXCHANGE_URL_VAR, Purpose::Exchange, |var| {
            std::env::var(var).ok()
        })
    }

    /// [`DatabaseConfig::from_lookup`] with the `PGHOSTADDR` value passed in,
    /// so tests do not depend on the environment.
    fn from_lookup_with_ambient_hostaddr(
        url_var: &'static str,
        purpose: Purpose,
        lookup: impl Fn(&str) -> Option<String>,
        ambient_hostaddr: Option<IpAddr>,
    ) -> Result<Self, ConfigError> {
        let get = |var| lookup(var).filter(|value| !value.is_empty());
        let url = get(url_var).ok_or(ConfigError::Missing(url_var))?;
        let scheme = url.split_once("://").map(|(scheme, _)| scheme);
        if !matches!(scheme, Some("postgres" | "postgresql")) {
            return Err(ConfigError::InvalidUrl(url_var));
        }
        // Checked before sqlx sees the URL: sqlx logs unrecognized query
        // parameters, with their values, while parsing.
        if has_unencoded_url_character(&url) {
            return Err(ConfigError::UnencodedUrlCharacter(url_var));
        }
        // Parse errors are dropped: their messages may echo part of the URL.
        let parsed = url::Url::parse(&url).map_err(|_| ConfigError::InvalidUrl(url_var))?;
        if parsed.fragment().is_some() {
            return Err(ConfigError::UrlFragment(url_var));
        }
        let pairs = query_pairs(&parsed);
        if !pairs.iter().all(|(key, _)| is_supported_query_key(key)) {
            return Err(ConfigError::UnsupportedQueryParameter(url_var));
        }
        if has_question_mark_in_name(&parsed, &pairs) {
            return Err(ConfigError::QuestionMarkInName(url_var));
        }
        let connect =
            PgConnectOptions::from_str(&url).map_err(|_| ConfigError::InvalidUrl(url_var))?;
        let hostaddr = url_hostaddr(&pairs).or(ambient_hostaddr);
        let mode = effective_ssl_mode(
            url_sets_ssl_mode(&pairs),
            is_remote(&connect, hostaddr),
            connect.get_ssl_mode(),
        );
        let connect = connect.ssl_mode(mode);
        let number = |var, default: u32, bounds| match get(var) {
            None => Ok(default),
            Some(value) => value.parse().map_err(|_| out_of_range(var, bounds)),
        };
        let max_connections = number(purpose.pool_size_var(), 10, MAX_CONNECTIONS)?;
        let acquire_timeout = number(ACQUIRE_TIMEOUT_VAR, 10, ACQUIRE_TIMEOUT_SECS)?;
        Self::build(
            purpose,
            connect,
            hostaddr,
            max_connections,
            Duration::from_secs(acquire_timeout.into()),
        )
    }

    /// The parsed connect options. Not public: their `Debug` prints the
    /// password.
    pub(super) fn connect_options(&self) -> &PgConnectOptions {
        &self.connect
    }

    /// The maximum number of pooled connections.
    pub fn max_connections(&self) -> u32 {
        self.max_connections
    }

    /// How long to wait for a pooled connection, including establishing one.
    pub fn acquire_timeout(&self) -> Duration {
        self.acquire_timeout
    }
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("purpose", &format_args!("{}", self.purpose.as_str()))
            .field("host", &self.connect.get_host())
            .field("hostaddr", &self.hostaddr)
            .field("port", &self.connect.get_port())
            .field("database", &self.connect.get_database())
            .field("username", &self.connect.get_username())
            .field("ssl_mode", &self.connect.get_ssl_mode())
            .field("max_connections", &self.max_connections)
            .field("acquire_timeout", &self.acquire_timeout)
            .finish_non_exhaustive()
    }
}

/// The configuration of `migrate`: its connection, and the runtime group
/// role it grants the runtime privileges to, if any.
///
/// - With [`MIGRATE_URL_VAR`] set and nonempty, `migrate` connects with that
///   URL, and [`RUNTIME_ROLE_VAR`] is required (no default: with a default
///   name, two instances in one cluster would share a runtime role).
///   [`DATABASE_URL_VAR`], the runtime URL, is not parsed: `migrate` does not
///   connect with it.
/// - Otherwise `migrate` falls back to [`DATABASE_URL_VAR`], as the one role
///   of the deployment, and grants nothing; [`RUNTIME_ROLE_VAR`] is not read.
///   The caller logs that the guard triggers are then a tripwire only.
///
/// Either way the URL is read by [`DatabaseConfig::from_lookup`] with
/// [`Purpose::Migrate`], so errors name the variable that was read. When
/// both URLs are set, a `PGHOSTADDR` in the process environment is refused
/// ([`ConfigError::AmbientHostaddrWithTwoUrls`]): sqlx would apply it to
/// whichever URL has no `hostaddr`, so one value would redirect both.
#[derive(Debug, Clone)]
pub struct MigrateConfig {
    database: DatabaseConfig,
    runtime_role: Option<String>,
    exchange_role: Option<String>,
}

impl MigrateConfig {
    /// Reads the configuration from the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|var| std::env::var(var).ok())
    }

    /// Reads the configuration through `lookup`, as
    /// [`DatabaseConfig::from_lookup`] does. `PGHOSTADDR` is read from the
    /// process environment, not through `lookup`, because that is where
    /// sqlx reads it.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        Self::from_lookup_with_ambient_hostaddr(lookup, std::env::var("PGHOSTADDR").ok())
    }

    /// [`MigrateConfig::from_lookup`] with the raw `PGHOSTADDR` value passed
    /// in, so tests do not depend on the environment.
    fn from_lookup_with_ambient_hostaddr(
        lookup: impl Fn(&str) -> Option<String>,
        ambient_hostaddr: Option<String>,
    ) -> Result<Self, ConfigError> {
        let get = |var| lookup(var).filter(|value: &String| !value.is_empty());
        // Parsed as sqlx parses it: an unparsable value is ignored.
        let ambient_address = ambient_hostaddr
            .as_deref()
            .and_then(|value| value.parse().ok());
        if get(MIGRATE_URL_VAR).is_none() {
            let database = DatabaseConfig::from_lookup_with_ambient_hostaddr(
                DATABASE_URL_VAR,
                Purpose::Migrate,
                &lookup,
                ambient_address,
            )?;
            return Ok(Self {
                database,
                runtime_role: None,
                exchange_role: None,
            });
        }
        let runtime_role = get(RUNTIME_ROLE_VAR).ok_or(ConfigError::RuntimeRoleMissing)?;
        if ambient_hostaddr.is_some_and(|value| !value.is_empty())
            && get(DATABASE_URL_VAR).is_some()
        {
            return Err(ConfigError::AmbientHostaddrWithTwoUrls);
        }
        let database = DatabaseConfig::from_lookup_with_ambient_hostaddr(
            MIGRATE_URL_VAR,
            Purpose::Migrate,
            &lookup,
            ambient_address,
        )?;
        Ok(Self {
            database,
            runtime_role: Some(runtime_role),
            exchange_role: get(EXCHANGE_ROLE_VAR),
        })
    }

    /// The connection `migrate` uses.
    pub fn database(&self) -> &DatabaseConfig {
        &self.database
    }

    /// The runtime group role to grant the runtime privileges to:
    /// [`RUNTIME_ROLE_VAR`] when [`MIGRATE_URL_VAR`] is set, `None` in the
    /// single-role fallback, which grants nothing.
    pub fn runtime_role(&self) -> Option<&str> {
        self.runtime_role.as_deref()
    }

    /// The exchange group role to grant the exchange privileges to:
    /// [`EXCHANGE_ROLE_VAR`], read only when [`MIGRATE_URL_VAR`] is set.
    pub fn exchange_role(&self) -> Option<&str> {
        self.exchange_role.as_deref()
    }
}

/// Whether the raw URL has a reserved character that was not
/// percent-encoded and moves a component boundary, which would let part of
/// the password land where sqlx logs it or `Debug` prints it:
///
/// - a second `@` in the authority: an `@` in the user name or password;
/// - an `@` after the authority (in the path, query or fragment): the
///   authority ended early at a `/`, `?` or `#` in the password, or the
///   database name or a query value has an `@`;
/// - a `/` in the path after the leading one: a `/` in the database name;
/// - a second `?` in the query: a `?` typed for `&`, as in
///   `?user=bob?password=x`, which would make the rest part of the user
///   name.
///
/// The authority ends at the first `/`, `?` or `#`, as in the URL parser.
/// This looks at the string as written, not at what a parser made of it,
/// because a parser accepts most of these URLs with a different meaning.
fn has_unencoded_url_character(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let path = tail.split(['?', '#']).next().unwrap_or_default();
    let query = tail
        .split('#')
        .next()
        .and_then(|before_fragment| before_fragment.split_once('?'))
        .map_or("", |(_, query)| query);
    authority.matches('@').count() > 1
        || tail.contains('@')
        || path.get(1..).is_some_and(|name| name.contains('/'))
        || query.contains('?')
}

/// The URL's decoded query pairs, which is how sqlx reads them (so an
/// encoded key such as `ssl%6Dode` means the same to both).
fn query_pairs(url: &url::Url) -> Vec<(String, String)> {
    url.query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

/// Whether sqlx acts on the decoded query `key`: one of [`QUERY_KEYS`], or
/// `options[NAME]` with a non-empty `NAME`, which sqlx passes to the server
/// as `-c NAME=value`. sqlx logs every other key with its value.
fn is_supported_query_key(key: &str) -> bool {
    QUERY_KEYS.contains(&key)
        || key
            .strip_prefix("options[")
            .and_then(|rest| rest.strip_suffix(']'))
            .is_some_and(|name| !name.is_empty())
}

/// Whether the user or database name the URL sets, in the user-info, the
/// path or the `user` and `dbname` query parameters, contains a `?` once
/// percent-decoded. `Debug` and the `connecting` log line print both names,
/// so a `?` typed for `&` there would print the rest of the query.
fn has_question_mark_in_name(url: &url::Url, pairs: &[(String, String)]) -> bool {
    // Percent-decoding yields a `?` only from a literal `?` or `%3F`.
    let has_question_mark =
        |raw: &str| raw.contains('?') || raw.to_ascii_uppercase().contains("%3F");
    has_question_mark(url.username())
        || has_question_mark(url.path())
        || pairs
            .iter()
            .any(|(key, value)| matches!(key.as_str(), "user" | "dbname") && value.contains('?'))
}

/// Whether the URL itself sets the SSL mode (`sslmode` or sqlx's `ssl-mode`
/// alias), as opposed to the mode coming from `PGSSLMODE` or a default.
fn url_sets_ssl_mode(pairs: &[(String, String)]) -> bool {
    pairs
        .iter()
        .any(|(key, _)| matches!(key.as_str(), "sslmode" | "ssl-mode"))
}

/// The `hostaddr` set in the URL, if any. sqlx applies the last one and
/// rejects a value that is not an IP address, so a value that does not parse
/// here cannot reach a connection.
fn url_hostaddr(pairs: &[(String, String)]) -> Option<IpAddr> {
    pairs
        .iter()
        .rev()
        .find(|(key, _)| key == "hostaddr")
        .and_then(|(_, value)| value.parse().ok())
}

/// The ambient `PGHOSTADDR`, read the way sqlx reads it (an unparsable value
/// is ignored).
fn env_hostaddr() -> Option<IpAddr> {
    std::env::var("PGHOSTADDR").ok()?.parse().ok()
}

/// Whether the connection leaves the machine: false for a Unix socket and
/// for a loopback target, true for every other host name or address. The
/// target is the `hostaddr` when one is set, because sqlx dials that address
/// in preference to the host name, and the host name otherwise.
fn is_remote(connect: &PgConnectOptions, hostaddr: Option<IpAddr>) -> bool {
    if connect.get_socket().is_some() || connect.get_host().starts_with('/') {
        return false;
    }
    if let Some(address) = hostaddr {
        return !address.is_loopback();
    }
    let host = connect
        .get_host()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Whether the connection leaves the machine with a mode weaker than
/// `verify-full`, which is what [`DatabaseConfig::new`] logs a WARN for.
fn is_weaker_than_verify_full_for_remote(
    connect: &PgConnectOptions,
    hostaddr: Option<IpAddr>,
) -> bool {
    is_remote(connect, hostaddr) && !matches!(connect.get_ssl_mode(), PgSslMode::VerifyFull)
}

/// The SSL mode to use. An explicit URL value wins. Otherwise `parsed`, which
/// may come from `PGSSLMODE`, is ignored: remote hosts get `verify-full`,
/// local ones sqlx's default `prefer`.
fn effective_ssl_mode(explicit: bool, remote: bool, parsed: PgSslMode) -> PgSslMode {
    match (explicit, remote) {
        (true, _) => parsed,
        (false, true) => PgSslMode::VerifyFull,
        (false, false) => PgSslMode::Prefer,
    }
}

fn out_of_range(var: &'static str, bounds: RangeInclusive<u32>) -> ConfigError {
    ConfigError::OutOfRange { var, bounds }
}

/// Reads [`SINGLE_ACTOR_MODE_VAR`] from the process environment (see
/// [`single_actor_mode_from_lookup`]).
///
/// # Errors
///
/// [`ConfigError::NotBoolean`] for any value but `true`, `false` or empty;
/// the server then refuses to start.
pub fn single_actor_mode_from_env() -> Result<bool, ConfigError> {
    single_actor_mode_from_lookup(|var| std::env::var_os(var))
}

/// Reads [`SINGLE_ACTOR_MODE_VAR`] through `lookup`: `true` or `false`,
/// exactly, in lowercase; unset or empty is `false`, as every other
/// variable of the service treats an empty value as unset. Anything else,
/// another spelling or a value that is not UTF-8 included, is an error
/// that names the variable and never repeats the value.
///
/// # Errors
///
/// [`ConfigError::NotBoolean`].
pub fn single_actor_mode_from_lookup(
    lookup: impl Fn(&str) -> Option<OsString>,
) -> Result<bool, ConfigError> {
    match lookup(SINGLE_ACTOR_MODE_VAR) {
        None => Ok(false),
        Some(value) if value.is_empty() || value == "false" => Ok(false),
        Some(value) if value == "true" => Ok(true),
        Some(_) => Err(ConfigError::NotBoolean(SINGLE_ACTOR_MODE_VAR)),
    }
}

/// Reads [`SIGNATURE_ALGORITHMS_VAR`] from the process environment (see
/// [`signature_algorithms_from_lookup`]).
///
/// # Errors
///
/// As [`signature_algorithms_from_lookup`]; the server then refuses to
/// start.
pub fn signature_algorithms_from_env() -> Result<AlgorithmPolicy, ConfigError> {
    signature_algorithms_from_lookup(|var| std::env::var_os(var))
}

/// Reads [`SIGNATURE_ALGORITHMS_VAR`] through `lookup`
/// ([`AlgorithmPolicy::parse_setting`]): unset or empty is every key
/// `allowed`. Then the "nothing usable" rule
/// ([`AlgorithmPolicy::check_usable`]). Every error names the variable and
/// never repeats the value.
///
/// # Errors
///
/// [`ConfigError::SignatureAlgorithms`] for a value that is not a setting,
/// one that is not UTF-8 included; [`ConfigError::NothingUsable`] for one
/// that leaves a surface nothing usable.
pub fn signature_algorithms_from_lookup(
    lookup: impl Fn(&str) -> Option<OsString>,
) -> Result<AlgorithmPolicy, ConfigError> {
    let policy = match lookup(SIGNATURE_ALGORITHMS_VAR) {
        None => AlgorithmPolicy::default(),
        Some(value) => {
            let text = value
                .to_str()
                .ok_or(ConfigError::SignatureAlgorithms(PolicyTextError::Syntax))?;
            AlgorithmPolicy::parse_setting(text).map_err(ConfigError::SignatureAlgorithms)?
        }
    };
    policy.check_usable().map_err(ConfigError::NothingUsable)?;
    Ok(policy)
}

/// Reads [`ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR`] from the process
/// environment (see [`acknowledge_algorithms_widening_from_lookup`]).
pub fn acknowledge_algorithms_widening_from_env() -> Option<OsString> {
    acknowledge_algorithms_widening_from_lookup(|var| std::env::var_os(var))
}

/// Reads [`ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR`] through `lookup`: the
/// value, compared byte for byte with the acknowledgement a widening
/// needs; unset or empty is `None`. Never an error: a value that matches
/// nothing (one that is not UTF-8 included) is logged and ignored, and a
/// widening it does not name is refused.
pub fn acknowledge_algorithms_widening_from_lookup(
    lookup: impl Fn(&str) -> Option<OsString>,
) -> Option<OsString> {
    lookup(ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR).filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `SKYOAUTH_SINGLE_ACTOR_MODE`: exactly `true` or `false`; unset or
    /// empty is `false`; anything else is refused, naming the variable and
    /// never the value.
    #[test]
    fn single_actor_mode_is_exactly_true_or_false() {
        let read = |value: Option<&str>| {
            single_actor_mode_from_lookup(|var| {
                assert_eq!(var, SINGLE_ACTOR_MODE_VAR);
                value.map(OsString::from)
            })
        };
        assert_eq!(SINGLE_ACTOR_MODE_VAR, "SKYOAUTH_SINGLE_ACTOR_MODE");
        assert_eq!(read(None), Ok(false));
        assert_eq!(read(Some("")), Ok(false));
        assert_eq!(read(Some("false")), Ok(false));
        assert_eq!(read(Some("true")), Ok(true));
        for value in [
            "TRUE",
            "True",
            "FALSE",
            "1",
            "0",
            "yes",
            "on",
            " true",
            "true ",
            "true\n",
            "t",
            "sam-value-5e1b",
        ] {
            let err = read(Some(value)).unwrap_err();
            assert_eq!(
                err,
                ConfigError::NotBoolean(SINGLE_ACTOR_MODE_VAR),
                "{value:?}"
            );
            let text = err.to_string();
            assert_eq!(
                text,
                "SKYOAUTH_SINGLE_ACTOR_MODE must be true or false (lowercase)"
            );
            assert_eq!(
                format!("{err:?}"),
                "NotBoolean(\"SKYOAUTH_SINGLE_ACTOR_MODE\")"
            );
        }
        // A value that is not UTF-8 is refused too.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let err = single_actor_mode_from_lookup(|_| Some(OsString::from_vec(vec![0x74, 0xff])))
                .unwrap_err();
            assert_eq!(err, ConfigError::NotBoolean(SINGLE_ACTOR_MODE_VAR));
        }
    }

    /// `SKYOAUTH_SIGNATURE_ALGORITHMS`: unset or empty is every key
    /// `allowed`; a setting is parsed and checked for "nothing usable";
    /// every refusal names the variable and never the value.
    #[test]
    fn signature_algorithms_parse_and_refuse_without_echoing() {
        use crate::algorithm_policy::{AlgorithmState, DEFAULT_CANONICAL, PolicyKey};
        let read = |value: Option<&str>| {
            signature_algorithms_from_lookup(|var| {
                assert_eq!(var, SIGNATURE_ALGORITHMS_VAR);
                value.map(OsString::from)
            })
        };
        assert_eq!(SIGNATURE_ALGORITHMS_VAR, "SKYOAUTH_SIGNATURE_ALGORITHMS");
        assert_eq!(read(None).unwrap().canonical(), DEFAULT_CANONICAL);
        assert_eq!(read(Some("")).unwrap().canonical(), DEFAULT_CANONICAL);
        let policy = read(Some("p256=flagged,rsa2048=refused")).unwrap();
        assert_eq!(policy.state(PolicyKey::P256), AlgorithmState::Flagged);
        assert_eq!(policy.state(PolicyKey::Rsa2048), AlgorithmState::Refused);
        assert_eq!(policy.state(PolicyKey::Rsa), AlgorithmState::Allowed);
        let policy = read(Some("p256=blocked")).unwrap();
        assert_eq!(policy.state(PolicyKey::P256), AlgorithmState::Blocked);
        for (value, reason) in [
            ("p256=block", PolicyTextError::UnknownState),
            ("value-7c2d=refused", PolicyTextError::Syntax),
            ("es256=refused", PolicyTextError::UnknownKey),
            ("p256=flagged,p256=refused", PolicyTextError::RepeatedKey),
            ("p256=flagged, rsa=refused", PolicyTextError::Syntax),
        ] {
            let err = read(Some(value)).unwrap_err();
            assert_eq!(err, ConfigError::SignatureAlgorithms(reason), "{value}");
            let text = format!("{err} {err:?}");
            assert!(text.starts_with("SKYOAUTH_SIGNATURE_ALGORITHMS "), "{text}");
            assert!(!text.contains(value), "{text}");
            assert!(!text.contains("7c2d"), "{text}");
        }
        assert_eq!(
            read(Some("p256=block")).unwrap_err().to_string(),
            "SKYOAUTH_SIGNATURE_ALGORITHMS names an unknown state; the states are allowed, \
             flagged, refused and blocked"
        );
        for (value, reason) in [
            ("ed25519=refused,p256=refused", NothingUsable::Identities),
            ("ed25519=blocked,p256=refused", NothingUsable::Identities),
            ("ed25519=blocked,p256=blocked", NothingUsable::Identities),
            (
                "ed25519=blocked,p256=blocked,p384=refused,p521=blocked,rsa=refused,\
                 rsa2048=blocked",
                NothingUsable::Everything,
            ),
            (
                "ed25519=refused,p256=refused,p384=refused,p521=refused,rsa=refused,\
                 rsa2048=refused",
                NothingUsable::Everything,
            ),
        ] {
            let err = read(Some(value)).unwrap_err();
            assert_eq!(err, ConfigError::NothingUsable(reason), "{value}");
            assert!(
                err.to_string()
                    .starts_with("SKYOAUTH_SIGNATURE_ALGORITHMS leaves nothing usable: it "),
                "{err}"
            );
        }
        // Refusing or blocking ed25519 alone is usable: the recovery key is
        // exempt.
        assert!(read(Some("ed25519=refused")).is_ok());
        assert!(read(Some("ed25519=blocked")).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let err = signature_algorithms_from_lookup(|_| {
                Some(OsString::from_vec(b"p256=flagged\xff".to_vec()))
            })
            .unwrap_err();
            assert_eq!(
                err,
                ConfigError::SignatureAlgorithms(PolicyTextError::Syntax)
            );
        }
    }

    /// The acknowledgement is read as given, never refused; empty is unset.
    #[test]
    fn the_widening_acknowledgement_is_read_as_given() {
        let read = |value: Option<&str>| {
            acknowledge_algorithms_widening_from_lookup(|var| {
                assert_eq!(var, ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR);
                value.map(OsString::from)
            })
        };
        assert_eq!(
            ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR,
            "SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING"
        );
        assert_eq!(read(None), None);
        assert_eq!(read(Some("")), None);
        assert_eq!(read(Some(" x;y;z ")), Some(OsString::from(" x;y;z ")));
    }

    const SECRET: &str = "s3cr3t-pw";

    /// Reads a configuration from `vars` alone: `PGHOSTADDR` is taken as
    /// unset whatever the environment says. (sqlx itself still reads the
    /// `PG*` variables; every URL here sets what the assertions depend on.)
    fn config(vars: &[(&str, &str)]) -> Result<DatabaseConfig, ConfigError> {
        config_with_ambient_hostaddr(vars, None)
    }

    fn config_with_ambient_hostaddr(
        vars: &[(&str, &str)],
        ambient_hostaddr: Option<IpAddr>,
    ) -> Result<DatabaseConfig, ConfigError> {
        DatabaseConfig::from_lookup_with_ambient_hostaddr(
            DATABASE_URL_VAR,
            Purpose::Runtime,
            |var| {
                vars.iter()
                    .find(|(k, _)| *k == var)
                    .map(|(_, v)| v.to_string())
            },
            ambient_hostaddr,
        )
    }

    #[test]
    fn defaults_apply_to_unset_and_empty_settings() {
        let url = format!("postgres://skyoauth:{SECRET}@db.example:5433/skyoauth");
        let config = config(&[(DATABASE_URL_VAR, &url), (MAX_CONNECTIONS_VAR, "")]).unwrap();
        assert_eq!(config.max_connections(), 10);
        assert_eq!(config.acquire_timeout(), Duration::from_secs(10));
        let connect = config.connect_options();
        assert_eq!(connect.get_host(), "db.example");
        assert_eq!(connect.get_port(), 5433);
        assert_eq!(connect.get_database(), Some("skyoauth"));
        assert_eq!(connect.get_application_name(), Some("skyoauth-service"));
    }

    #[test]
    fn explicit_settings_within_bounds_are_used() {
        let config = config(&[
            (DATABASE_URL_VAR, "postgresql://localhost/skyoauth"),
            (MAX_CONNECTIONS_VAR, "100"),
            (ACQUIRE_TIMEOUT_VAR, "1"),
        ])
        .unwrap();
        assert_eq!(config.max_connections(), 100);
        assert_eq!(config.acquire_timeout(), Duration::from_secs(1));
    }

    #[test]
    fn missing_or_empty_url_is_rejected() {
        for vars in [&[][..], &[(DATABASE_URL_VAR, "")][..]] {
            let err = config(vars).unwrap_err();
            assert_eq!(err.to_string(), "SKYOAUTH_DATABASE_URL is not set");
        }
    }

    #[test]
    fn invalid_url_is_rejected_without_echoing_it() {
        for url in [
            format!("mysql://root:{SECRET}@localhost/db"),
            format!("postgres://root:{SECRET}@localhost:notaport/db"),
            SECRET.to_string(),
        ] {
            let err = config(&[(DATABASE_URL_VAR, &url)]).unwrap_err();
            assert_eq!(err, ConfigError::InvalidUrl(DATABASE_URL_VAR), "{url}");
            assert!(!err.to_string().contains(SECRET));
        }
    }

    #[test]
    fn out_of_range_settings_are_rejected() {
        let url = (DATABASE_URL_VAR, "postgres://localhost/skyoauth");
        for (var, value) in [
            (MAX_CONNECTIONS_VAR, "0"),
            (MAX_CONNECTIONS_VAR, "101"),
            (MAX_CONNECTIONS_VAR, "ten"),
            (ACQUIRE_TIMEOUT_VAR, "0"),
            (ACQUIRE_TIMEOUT_VAR, "301"),
            (ACQUIRE_TIMEOUT_VAR, "-1"),
        ] {
            let err = config(&[url, (var, value)]).unwrap_err();
            assert!(
                matches!(&err, ConfigError::OutOfRange { var: v, .. } if *v == var),
                "{var}={value}: {err:?}"
            );
        }
        assert_eq!(
            config(&[url, (MAX_CONNECTIONS_VAR, "0")])
                .unwrap_err()
                .to_string(),
            "SKYOAUTH_DATABASE_MAX_CONNECTIONS must be an integer from 1 to 100"
        );
        // The exchange pool's refusals name its own variable.
        let exchange = |size: &'static str| {
            DatabaseConfig::from_lookup(EXCHANGE_URL_VAR, Purpose::Exchange, |var| match var {
                EXCHANGE_URL_VAR => Some("postgres://localhost/skyoauth".to_owned()),
                EXCHANGE_MAX_CONNECTIONS_VAR => Some(size.to_owned()),
                _ => None,
            })
        };
        for size in ["0", "101", "ten"] {
            assert_eq!(
                exchange(size).unwrap_err().to_string(),
                "SKYOAUTH_DATABASE_EXCHANGE_MAX_CONNECTIONS must be an integer from 1 to 100"
            );
        }
        assert_eq!(
            config(&[url, (ACQUIRE_TIMEOUT_VAR, "10")])
                .unwrap()
                .max_connections(),
            10
        );
    }

    #[test]
    fn debug_redacts_password_from_url_and_query() {
        for url in [
            format!("postgres://skyoauth:{SECRET}@db.example/skyoauth"),
            format!("postgres://skyoauth@db.example/skyoauth?password={SECRET}"),
        ] {
            let debug = format!("{:?}", config(&[(DATABASE_URL_VAR, &url)]).unwrap());
            assert!(!debug.contains(SECRET), "{debug}");
            assert!(debug.contains("db.example"), "{debug}");
        }
    }

    fn ssl_mode(url: &str) -> PgSslMode {
        config(&[(DATABASE_URL_VAR, url)])
            .unwrap()
            .connect_options()
            .get_ssl_mode()
    }

    #[test]
    fn remote_hosts_default_to_verify_full() {
        for host in [
            "db.example",
            "10.0.0.5",
            "[2001:db8::1]",
            "localhost.example",
        ] {
            let mode = ssl_mode(&format!("postgres://u@{host}/skyoauth"));
            assert!(matches!(mode, PgSslMode::VerifyFull), "{host}: {mode:?}");
        }
    }

    #[test]
    fn local_hosts_default_to_prefer() {
        for url in [
            "postgres://u@localhost/skyoauth",
            "postgres://u@LOCALHOST:5433/skyoauth",
            "postgres://u@127.0.0.1/skyoauth",
            "postgres://u@127.1.2.3/skyoauth",
            "postgres://u@[::1]/skyoauth",
            "postgres:///skyoauth?host=/var/run/postgresql",
        ] {
            let mode = ssl_mode(url);
            assert!(matches!(mode, PgSslMode::Prefer), "{url}: {mode:?}");
        }
    }

    #[test]
    fn an_explicit_mode_in_the_url_is_used_as_written() {
        for (query, expected) in [
            ("sslmode=disable", "Disable"),
            ("sslmode=require", "Require"),
            ("sslmode=verify-ca", "VerifyCa"),
            ("sslmode=verify-full", "VerifyFull"),
            ("ssl-mode=allow", "Allow"),
            ("application_name=x&sslmode=prefer", "Prefer"),
        ] {
            let mode = ssl_mode(&format!("postgres://u@db.example/skyoauth?{query}"));
            assert_eq!(format!("{mode:?}"), expected, "{query}");
        }
        let local = ssl_mode("postgres://u@localhost/skyoauth?sslmode=require");
        assert!(matches!(local, PgSslMode::Require));
    }

    /// sqlx builds the database TLS client from
    /// `rustls::crypto::aws_lc_rs::default_provider()` and cannot be handed
    /// a provider, so its key exchange order is `rustls`'s default one,
    /// which offers the hybrid post-quantum group X25519MLKEM768 first only
    /// with `rustls`'s `prefer-post-quantum` feature (`service/Cargo.toml`).
    /// This pins that feature: without it the hybrid group comes last.
    #[test]
    fn the_database_tls_client_offers_the_hybrid_group_first() {
        use tokio_rustls::rustls::{NamedGroup, crypto::aws_lc_rs};
        let defaults: Vec<NamedGroup> = aws_lc_rs::DEFAULT_KX_GROUPS
            .iter()
            .map(|group| group.name())
            .collect();
        let provider: Vec<NamedGroup> = aws_lc_rs::default_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(
            defaults[..2],
            [NamedGroup::X25519MLKEM768, NamedGroup::X25519]
        );
        assert_eq!(provider, defaults);
    }

    fn sets(url: &str) -> bool {
        url_sets_ssl_mode(&query_pairs(&url::Url::parse(url).unwrap()))
    }

    #[test]
    fn only_the_url_query_counts_as_setting_the_mode() {
        assert!(sets("postgres://h/db?sslmode=require"));
        assert!(sets("postgres://h/db?a=b&ssl-mode=require#x"));
        assert!(sets("postgres://h/db?ssl%6Dode=require"));
        assert!(sets("postgres://h/db?%73slmode=require"));
        assert!(!sets("postgres://h/db"));
        assert!(!sets("postgres://h/db?sslrootcert=/ca.pem"));
        assert!(!sets("postgres://u:sslmode=x@h/db"));
        assert!(!sets("postgres://h/db#sslmode=require"));
        assert!(!sets("postgres://h/db?xsslmode=require"));
    }

    #[test]
    fn an_encoded_ssl_mode_key_is_an_explicit_mode() {
        // sqlx decodes the key, so the URL asks for verify-full; the default
        // for a loopback host (prefer) must not replace it.
        let mode = ssl_mode("postgres://u@localhost/skyoauth?ssl%6Dode=verify-full");
        assert!(matches!(mode, PgSslMode::VerifyFull), "{mode:?}");
        let mode = ssl_mode("postgres://u@db.example/skyoauth?ssl%2Dmode=disable");
        assert!(matches!(mode, PgSslMode::Disable), "{mode:?}");
    }

    #[test]
    fn the_hostaddr_decides_what_counts_as_remote() {
        // sqlx dials `hostaddr` in preference to the host name.
        for (url, expected) in [
            ("postgres://u@localhost/db?hostaddr=10.0.0.5", "VerifyFull"),
            (
                "postgres://u@localhost/db?hostaddr=%31%30.0.0.5",
                "VerifyFull",
            ),
            (
                "postgres://u@127.0.0.1/db?hostaddr=2001:db8::1",
                "VerifyFull",
            ),
            ("postgres://u@db.example/db?hostaddr=127.0.0.1", "Prefer"),
            ("postgres://u@db.example/db?hostaddr=::1", "Prefer"),
            ("postgres://u@db.example/db?hostaddr=10.0.0.5", "VerifyFull"),
            // The last `hostaddr` wins, as in sqlx.
            (
                "postgres://u@db.example/db?hostaddr=10.0.0.5&hostaddr=127.0.0.1",
                "Prefer",
            ),
        ] {
            let mode = ssl_mode(url);
            assert_eq!(format!("{mode:?}"), expected, "{url}");
        }
    }

    #[test]
    fn a_loopback_name_with_a_remote_hostaddr_is_flagged_when_weak() {
        assert!(warns(
            "postgres://u@localhost/db?hostaddr=10.0.0.5&sslmode=prefer"
        ));
        assert!(!warns(
            "postgres://u@db.example/db?hostaddr=127.0.0.1&sslmode=prefer"
        ));
        assert!(!warns("postgres://u@localhost/db?hostaddr=10.0.0.5"));
    }

    #[test]
    fn the_ambient_mode_never_overrides_the_default() {
        // `parsed` stands for whatever PGSSLMODE produced.
        for parsed in [
            PgSslMode::Disable,
            PgSslMode::Allow,
            PgSslMode::Prefer,
            PgSslMode::Require,
            PgSslMode::VerifyCa,
            PgSslMode::VerifyFull,
        ] {
            let remote = effective_ssl_mode(false, true, parsed);
            assert!(matches!(remote, PgSslMode::VerifyFull), "{parsed:?}");
            let local = effective_ssl_mode(false, false, parsed);
            assert!(matches!(local, PgSslMode::Prefer), "{parsed:?}");
            let explicit = effective_ssl_mode(true, true, parsed);
            assert_eq!(format!("{explicit:?}"), format!("{parsed:?}"));
        }
    }

    // The WARN itself is checked on the built binary in
    // `service/tests/tls_entry.rs`. A unit test cannot capture it reliably:
    // tracing caches each callsite's interest process-wide, so a scoped
    // subscriber races with other tests running in parallel threads.
    fn warns(url: &str) -> bool {
        flagged(&config(&[(DATABASE_URL_VAR, url)]).unwrap())
    }

    fn flagged(config: &DatabaseConfig) -> bool {
        is_weaker_than_verify_full_for_remote(config.connect_options(), config.hostaddr)
    }

    #[test]
    fn a_weak_explicit_mode_for_a_remote_host_is_flagged_for_a_warning() {
        for mode in ["disable", "allow", "prefer", "require", "verify-ca"] {
            let url = format!("postgres://u:{SECRET}@db.example/skyoauth?sslmode={mode}");
            assert!(warns(&url), "{mode}");
        }
    }

    #[test]
    fn strict_or_local_configurations_are_not_flagged() {
        for url in [
            "postgres://u@db.example/skyoauth",
            "postgres://u@db.example/skyoauth?sslmode=verify-full",
            "postgres://u@localhost/skyoauth?sslmode=disable",
            "postgres://u@localhost/skyoauth",
            "postgres:///skyoauth?host=/var/run/postgresql&sslmode=disable",
        ] {
            assert!(!warns(url), "{url}");
        }
    }

    #[test]
    fn debug_shows_the_ssl_mode() {
        let remote = config(&[(DATABASE_URL_VAR, "postgres://u@db.example/skyoauth")]).unwrap();
        assert!(format!("{remote:?}").contains("ssl_mode: VerifyFull"));
        let local = config(&[(DATABASE_URL_VAR, "postgres://u@localhost/skyoauth")]).unwrap();
        assert!(format!("{local:?}").contains("ssl_mode: Prefer"));
    }

    #[test]
    fn unencoded_reserved_characters_that_move_a_boundary_are_detected() {
        for url in [
            // `?`, `/` or `#` in the password ends the authority early.
            "postgres://u:40417?tail@db.example/db",
            "postgres://u:40417/tail@db.example/db",
            "postgres://u:/tail@db.example/db",
            "postgres://u:40417#tail@db.example/db",
            "postgres://u:a?b/c#d@db.example:5432/db?sslmode=require",
            // `@` in the user name or password.
            "postgres://u:p@ss@db.example/db",
            "postgres://admin@server:pw@db.example/db",
            // `@` or `/` in the database name, `@` in the query or fragment.
            "postgres://u@db.example/d@b",
            "postgres://u@db.example/a/b",
            "postgres://u@db.example//db",
            "postgres://u@db.example/db?user=admin@server",
            "postgres://u@db.example/db#a@b",
            "postgres://db.example?x@y",
            // A second `?` in the query: a `?` typed for `&`.
            "postgres://u@db.example/db?password=a/b?c",
            "postgres://u@db.example/db?user=bob?password=x",
            "postgres://u@db.example/db?dbname=x?password=y",
            "postgres://db.example?a?b",
        ] {
            assert!(has_unencoded_url_character(url), "{url}");
        }
    }

    #[test]
    fn encoded_or_well_placed_reserved_characters_are_accepted() {
        for url in [
            "postgres://u:40417%3Ftail@db.example/db",
            "postgres://u:40417%2Ftail%23x@db.example/db",
            "postgres://u:p%40ss@db.example/db",
            "postgres://admin%40server:pw@db.example/db",
            "postgres://u@db.example/a%2Fb",
            "postgres://u:pw@db.example",
            "postgres://u:pw@db.example/",
            "postgres://u:pw@[::1]:5432/db",
            "postgres://db.example/db",
            "postgres:///db?host=/var/run/postgresql",
            "postgres://u@db.example/db?sslrootcert=/etc/ssl/ca.pem&sslmode=verify-full",
            "postgres://u@db.example/db?password=a/b%3Fc",
            "postgres://u@db.example/db?user=admin%40server",
            // A `?` after the query is in the fragment, rejected on its own.
            "postgres://u@db.example/db?sslmode=require#a?b",
        ] {
            assert!(!has_unencoded_url_character(url), "{url}");
        }
    }

    #[test]
    fn a_url_with_an_unencoded_password_character_is_rejected_without_echoing_it() {
        for separator in ["?", "/", "#", "@"] {
            let url = format!("postgres://u:40417{separator}{SECRET}@db.example/skyoauth");
            let err = config(&[(DATABASE_URL_VAR, &url)]).unwrap_err();
            assert_eq!(
                err,
                ConfigError::UnencodedUrlCharacter(DATABASE_URL_VAR),
                "{url}"
            );
            let message = err.to_string();
            assert!(message.contains("percent-encoded"), "{message}");
            assert!(
                message.contains("'@' or '?' in the query or fragment"),
                "{message}"
            );
            for fragment in [SECRET, "40417", "db.example"] {
                assert!(!message.contains(fragment), "{message}");
            }
        }
        let encoded = format!("postgres://u:40417%3F{SECRET}@db.example/skyoauth");
        assert!(config(&[(DATABASE_URL_VAR, &encoded)]).is_ok());
    }

    /// A value sqlx accepts for each supported key.
    fn sample_value(key: &str) -> &'static str {
        match key {
            "sslmode" | "ssl-mode" => "require",
            "statement-cache-capacity" => "10",
            "host" => "db.example",
            "hostaddr" => "10.0.0.5",
            "port" => "5433",
            "dbname" | "user" | "application_name" => "name",
            "password" => SECRET,
            "options" => "-c%20search_path%3Dpublic",
            _ => "/etc/ssl/file.pem",
        }
    }

    #[test]
    fn every_query_key_sqlx_acts_on_is_accepted() {
        let mut queries: Vec<String> = QUERY_KEYS
            .iter()
            .map(|key| format!("{key}={}", sample_value(key)))
            .collect();
        queries.extend(
            [
                "options[search_path]=public",
                "options%5Bsearch_path%5D=public",
                "ssl%6Dode=verify-full",
                "sslmode=require&port=5433&password=a%26b%3Fc%23d",
            ]
            .map(String::from),
        );
        for query in queries {
            let url = format!("postgres://u@db.example/skyoauth?{query}");
            let result = config(&[(DATABASE_URL_VAR, &url)]);
            assert!(result.is_ok(), "{query}: {result:?}");
        }
        assert_eq!(QUERY_KEYS.len(), 18);
    }

    /// Keys sqlx would log with their value: libpq parameters it ignores,
    /// near misses of supported keys, and malformed `options[...]` forms.
    const REJECTED_KEYS: [&str; 22] = [
        "sslpassword",
        "connect_timeout",
        "channel_binding",
        "target_session_attrs",
        "keepalives",
        "gssencmode",
        "passfile",
        "service",
        "sslnegotiation",
        "require_auth",
        "load_balance_hosts",
        "SSLMODE",
        "Password",
        "ssl_mode",
        "password%20",
        "ssl%2Dpassword",
        "x-api-token",
        "",
        "options[",
        "options[]",
        "options]",
        "xoptions[a]",
    ];

    #[test]
    fn query_keys_sqlx_does_not_act_on_are_rejected() {
        for key in REJECTED_KEYS {
            assert!(!is_supported_query_key(key), "{key}");
        }
        for key in QUERY_KEYS {
            assert!(is_supported_query_key(key), "{key}");
        }
        assert!(is_supported_query_key("options[search_path]"));
    }

    #[test]
    fn an_unsupported_query_key_is_rejected_without_echoing_any_of_the_url() {
        let canonical = ConfigError::UnsupportedQueryParameter(DATABASE_URL_VAR).to_string();
        for key in REJECTED_KEYS {
            for query in [
                format!("{key}={SECRET}"),
                format!("sslmode=verify-full&{key}={SECRET}"),
            ] {
                let url = format!("postgres://u@db.example/skyoauth?{query}");
                let err = config(&[(DATABASE_URL_VAR, &url)]).unwrap_err();
                assert_eq!(
                    err,
                    ConfigError::UnsupportedQueryParameter(DATABASE_URL_VAR),
                    "{url}"
                );
                let message = err.to_string();
                assert_eq!(message, canonical);
                assert!(!message.contains(SECRET), "{message}");
                if !key.is_empty() && !key.starts_with("options") {
                    assert!(!message.contains(key), "{key}: {message}");
                }
            }
        }
        // A key with no value, and the tail of a query password split at an
        // unencoded `&`.
        for url in [
            "postgres://u@db.example/skyoauth?pw-tail".to_string(),
            format!("postgres://u@db.example/skyoauth?password=pw-head&{SECRET}"),
        ] {
            let err = config(&[(DATABASE_URL_VAR, &url)]).unwrap_err();
            assert_eq!(
                err,
                ConfigError::UnsupportedQueryParameter(DATABASE_URL_VAR),
                "{url}"
            );
        }
        assert!(canonical.contains(
            "sslmode, ssl-mode, sslrootcert, ssl-root-cert, ssl-ca, sslcert, ssl-cert, \
             sslkey, ssl-key, statement-cache-capacity, host, hostaddr, port, dbname, \
             user, password, application_name, options and options[NAME]"
        ));
    }

    #[test]
    fn a_fragment_is_rejected_without_echoing_it() {
        for url in [
            format!("postgres://u@db.example/skyoauth#{SECRET}"),
            "postgres://u@db.example/skyoauth?sslmode=verify-full#".to_string(),
            format!(
                "postgres://u@db.example/skyoauth?password=pw-head#{SECRET}&sslmode=verify-full"
            ),
            format!("postgres://u@db.example#{SECRET}"),
        ] {
            let err = config(&[(DATABASE_URL_VAR, &url)]).unwrap_err();
            assert_eq!(err, ConfigError::UrlFragment(DATABASE_URL_VAR), "{url}");
            let message = err.to_string();
            assert!(message.contains("'#' fragment"), "{message}");
            assert!(!message.contains(SECRET), "{message}");
        }
    }

    #[test]
    fn a_second_question_mark_in_the_query_is_rejected() {
        for query in [
            format!("user=bob?password={SECRET}"),
            format!("dbname=x?password={SECRET}"),
            format!("sslmode=require?password={SECRET}"),
            format!("password=pw-head?{SECRET}"),
        ] {
            let url = format!("postgres://u@db.example/skyoauth?{query}");
            let err = config(&[(DATABASE_URL_VAR, &url)]).unwrap_err();
            assert_eq!(
                err,
                ConfigError::UnencodedUrlCharacter(DATABASE_URL_VAR),
                "{url}"
            );
            assert!(!err.to_string().contains(SECRET));
        }
    }

    #[test]
    fn a_question_mark_in_a_user_or_database_name_is_rejected() {
        for url in [
            format!("postgres://bob%3Fpassword%3D{SECRET}@db.example/skyoauth"),
            format!("postgres://u@db.example/x%3fpassword%3D{SECRET}"),
            format!("postgres://u@db.example/skyoauth?user=bob%3Fpassword%3D{SECRET}"),
            format!("postgres://u@db.example/skyoauth?dbname=x%3F{SECRET}"),
        ] {
            assert!(!has_unencoded_url_character(&url), "{url}");
            let err = config(&[(DATABASE_URL_VAR, &url)]).unwrap_err();
            assert_eq!(
                err,
                ConfigError::QuestionMarkInName(DATABASE_URL_VAR),
                "{url}"
            );
            assert!(!err.to_string().contains(SECRET));
        }
        // A `?` elsewhere, percent-encoded, is fine.
        for url in [
            "postgres://u:pw%3F@db.example/skyoauth",
            "postgres://u@db.example/skyoauth?password=a%3Fb",
            "postgres://u@db.example/skyoauth?application_name=a%3Fb",
        ] {
            let result = config(&[(DATABASE_URL_VAR, url)]);
            assert!(result.is_ok(), "{url}: {result:?}");
        }
    }

    const REMOTE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 5));
    const LOOPBACK: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    /// Connect options that depend on no ambient `PG*` setting the tests
    /// look at.
    fn options(host: &str) -> PgConnectOptions {
        PgConnectOptions::new_without_pgpass()
            .host(host)
            .ssl_mode(PgSslMode::Prefer)
    }

    fn new_config(
        host: &str,
        hostaddr: Option<IpAddr>,
        ambient_hostaddr: Option<IpAddr>,
    ) -> DatabaseConfig {
        DatabaseConfig::with_ambient_hostaddr(
            options(host),
            hostaddr,
            ambient_hostaddr,
            1,
            Duration::from_secs(1),
        )
        .unwrap()
    }

    #[test]
    fn a_hostaddr_given_to_new_is_dialed_and_decides_remote() {
        let config = new_config("localhost", Some(REMOTE), None);
        assert_eq!(config.hostaddr, Some(REMOTE));
        assert!(flagged(&config));
        assert!(format!("{config:?}").contains("hostaddr: Some(10.0.0.5)"));
        // Applied to the options, so the dialed address is the judged one.
        let options = format!("{:?}", config.connect_options());
        assert!(options.contains("hostaddr: Some(10.0.0.5)"), "{options}");

        let config = new_config("db.example", Some(LOOPBACK), None);
        assert!(!flagged(&config));
    }

    #[test]
    fn a_hostaddr_given_to_new_overrides_the_ambient_one() {
        let config = new_config("db.example", Some(LOOPBACK), Some(REMOTE));
        assert_eq!(config.hostaddr, Some(LOOPBACK));
        assert!(!flagged(&config));
        assert!(format!("{config:?}").contains("hostaddr: Some(127.0.0.1)"));

        let config = new_config("localhost", Some(REMOTE), Some(LOOPBACK));
        assert!(flagged(&config));
    }

    #[test]
    fn without_a_hostaddr_new_uses_the_ambient_one() {
        let config = new_config("localhost", None, Some(REMOTE));
        assert_eq!(config.hostaddr, Some(REMOTE));
        assert!(flagged(&config));

        let config = new_config("localhost", None, None);
        assert_eq!(config.hostaddr, None);
        assert!(!flagged(&config));
        assert!(format!("{config:?}").contains("hostaddr: None"));
    }

    /// `new` without a `hostaddr` leaves the one on the options alone: the
    /// ambient value is only judged, never written onto them.
    #[test]
    fn without_a_hostaddr_new_keeps_the_address_set_on_the_options() {
        let preset = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2));
        let config = DatabaseConfig::with_ambient_hostaddr(
            options("localhost").hostaddr(preset),
            None,
            Some(REMOTE),
            1,
            Duration::from_secs(1),
        )
        .unwrap();
        // `Debug` of the options shows the address sqlx will dial.
        let dialed = format!("{:?}", config.connect_options());
        assert!(dialed.contains("hostaddr: Some(127.0.0.2)"), "{dialed}");
        // The preset address cannot be read back, so the judgement (and
        // the config's `Debug`) can only use the ambient one.
        assert_eq!(config.hostaddr, Some(REMOTE));
    }

    /// Through the public `new`: an explicit address is applied, replacing
    /// one already on the options, and stored. It wins over any ambient
    /// `PGHOSTADDR`, so this holds whatever the environment says.
    #[test]
    fn new_applies_and_stores_an_explicit_hostaddr() {
        let preset = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2));
        for connect in [options("localhost"), options("localhost").hostaddr(preset)] {
            let config =
                DatabaseConfig::new(connect, Some(REMOTE), 1, Duration::from_secs(1)).unwrap();
            assert_eq!(config.hostaddr, Some(REMOTE));
            assert!(flagged(&config));
            let dialed = format!("{:?}", config.connect_options());
            assert!(dialed.contains("hostaddr: Some(10.0.0.5)"), "{dialed}");
        }
    }

    /// Set on the child process that the next test starts.
    const PGHOSTADDR_CHILD_VAR: &str = "SKYOAUTH_TEST_PGHOSTADDR_CHILD";

    /// The public constructors read `PGHOSTADDR` from the process
    /// environment. A test cannot set it in-process (`set_var` is unsafe and
    /// unsafe code is forbidden), so this test runs itself again as a child
    /// process with `PGHOSTADDR=10.0.0.5`, and the child does the checks.
    #[test]
    fn the_public_constructors_judge_on_the_ambient_pghostaddr() {
        if std::env::var_os(PGHOSTADDR_CHILD_VAR).is_some() {
            let config =
                DatabaseConfig::new(options("localhost"), None, 1, Duration::from_secs(1)).unwrap();
            assert_eq!(config.hostaddr, Some(REMOTE));
            assert!(flagged(&config));
            let config = DatabaseConfig::new(
                options("localhost"),
                Some(LOOPBACK),
                1,
                Duration::from_secs(1),
            )
            .unwrap();
            assert_eq!(config.hostaddr, Some(LOOPBACK));
            assert!(!flagged(&config));
            let config = DatabaseConfig::from_lookup(DATABASE_URL_VAR, Purpose::Runtime, |var| {
                (var == DATABASE_URL_VAR).then(|| "postgres://u@localhost/db".to_string())
            })
            .unwrap();
            assert_eq!(config.hostaddr, Some(REMOTE));
            assert!(matches!(
                config.connect_options().get_ssl_mode(),
                PgSslMode::VerifyFull
            ));
            return;
        }
        let (_, module) = module_path!().split_once("::").unwrap();
        let test = format!("{module}::the_public_constructors_judge_on_the_ambient_pghostaddr");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([test.as_str(), "--exact", "--nocapture"])
            .env(PGHOSTADDR_CHILD_VAR, "1")
            .env("PGHOSTADDR", "10.0.0.5")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "child test failed or did not run:\n{stdout}{stderr}"
        );
    }

    #[test]
    fn the_url_hostaddr_overrides_the_ambient_one() {
        let ambient = |url: &str| {
            let config =
                config_with_ambient_hostaddr(&[(DATABASE_URL_VAR, url)], Some(REMOTE)).unwrap();
            (config.connect_options().get_ssl_mode(), config.hostaddr)
        };
        let (mode, hostaddr) = ambient("postgres://u@localhost/db");
        assert!(matches!(mode, PgSslMode::VerifyFull), "{mode:?}");
        assert_eq!(hostaddr, Some(REMOTE));
        let (mode, hostaddr) = ambient("postgres://u@localhost/db?hostaddr=127.0.0.1");
        assert!(matches!(mode, PgSslMode::Prefer), "{mode:?}");
        assert_eq!(hostaddr, Some(LOOPBACK));
    }

    // The migrate configuration (runtime-role proposal, R3, R4 and R4a).

    const MIGRATE_SECRET: &str = "m1gr4te-pw";

    fn migrate_config(
        vars: &[(&str, &str)],
        ambient_hostaddr: Option<&str>,
    ) -> Result<MigrateConfig, ConfigError> {
        MigrateConfig::from_lookup_with_ambient_hostaddr(
            |var| {
                vars.iter()
                    .find(|(k, _)| *k == var)
                    .map(|(_, v)| v.to_string())
            },
            ambient_hostaddr.map(String::from),
        )
    }

    fn migrate_url() -> String {
        format!("postgres://migrator:{MIGRATE_SECRET}@migrate-db.example:5433/skyoauth")
    }

    fn runtime_url() -> String {
        format!("postgres://runtime:{SECRET}@runtime-db.example:5434/skyoauth")
    }

    #[test]
    fn the_migrate_url_takes_precedence_over_the_runtime_url() {
        let (migrate, runtime) = (migrate_url(), runtime_url());
        let (migrate, runtime) = (migrate.as_str(), runtime.as_str());
        let config = migrate_config(
            &[
                (DATABASE_URL_VAR, runtime),
                (MIGRATE_URL_VAR, migrate),
                (RUNTIME_ROLE_VAR, "skyoauth_runtime"),
            ],
            None,
        )
        .unwrap();
        assert_eq!(config.runtime_role(), Some("skyoauth_runtime"));
        let connect = config.database().connect_options();
        assert_eq!(connect.get_host(), "migrate-db.example");
        assert_eq!(connect.get_port(), 5433);
        assert_eq!(connect.get_username(), "migrator");
        assert_eq!(config.database().purpose, Purpose::Migrate);
        // The runtime URL is not parsed by `migrate`.
        let config = migrate_config(
            &[
                (DATABASE_URL_VAR, "mysql://not-a-postgres-url"),
                (MIGRATE_URL_VAR, migrate),
                (RUNTIME_ROLE_VAR, "skyoauth_runtime"),
            ],
            None,
        )
        .unwrap();
        assert_eq!(config.database().connect_options().get_port(), 5433);
    }

    #[test]
    fn without_a_migrate_url_migrate_falls_back_to_the_runtime_url_with_no_role() {
        let runtime = runtime_url();
        let runtime = runtime.as_str();
        for vars in [
            &[(DATABASE_URL_VAR, runtime)][..],
            &[(DATABASE_URL_VAR, runtime), (MIGRATE_URL_VAR, "")][..],
            // The role variable is not read without the migrate URL.
            &[
                (DATABASE_URL_VAR, runtime),
                (MIGRATE_URL_VAR, ""),
                (RUNTIME_ROLE_VAR, "skyoauth_runtime"),
            ][..],
        ] {
            let config = migrate_config(vars, None).unwrap();
            assert_eq!(config.runtime_role(), None, "{vars:?}");
            let connect = config.database().connect_options();
            assert_eq!(connect.get_host(), "runtime-db.example");
            assert_eq!(connect.get_username(), "runtime");
            assert_eq!(config.database().purpose, Purpose::Migrate);
        }
        for vars in [
            &[][..],
            &[(MIGRATE_URL_VAR, ""), (DATABASE_URL_VAR, "")][..],
        ] {
            let err = migrate_config(vars, None).unwrap_err();
            assert_eq!(err, ConfigError::Missing(DATABASE_URL_VAR));
            assert_eq!(err.to_string(), "SKYOAUTH_DATABASE_URL is not set");
        }
    }

    #[test]
    fn the_runtime_role_is_required_with_the_migrate_url() {
        let (migrate, runtime) = (migrate_url(), runtime_url());
        let (migrate, runtime) = (migrate.as_str(), runtime.as_str());
        for vars in [
            &[(MIGRATE_URL_VAR, migrate)][..],
            &[(MIGRATE_URL_VAR, migrate), (RUNTIME_ROLE_VAR, "")][..],
            &[(MIGRATE_URL_VAR, migrate), (DATABASE_URL_VAR, runtime)][..],
        ] {
            let err = migrate_config(vars, None).unwrap_err();
            assert_eq!(err, ConfigError::RuntimeRoleMissing);
            let message = err.to_string();
            assert!(
                message.starts_with("SKYOAUTH_DATABASE_RUNTIME_ROLE is not set;"),
                "{message}"
            );
            assert!(
                message.contains("SKYOAUTH_DATABASE_MIGRATE_URL"),
                "{message}"
            );
            for fragment in [MIGRATE_SECRET, SECRET, "migrator", "example", "postgres://"] {
                assert!(!message.contains(fragment), "{message}");
            }
        }
    }

    #[test]
    fn pghostaddr_is_refused_when_both_urls_are_set() {
        let (migrate, runtime) = (migrate_url(), runtime_url());
        let (migrate, runtime) = (migrate.as_str(), runtime.as_str());
        let both = [
            (MIGRATE_URL_VAR, migrate),
            (DATABASE_URL_VAR, runtime),
            (RUNTIME_ROLE_VAR, "skyoauth_runtime"),
        ];
        // An unparsable value is refused too: the check is on the variable.
        for ambient in ["10.0.0.5", "127.0.0.1", "not-an-address"] {
            let err = migrate_config(&both, Some(ambient)).unwrap_err();
            assert_eq!(err, ConfigError::AmbientHostaddrWithTwoUrls, "{ambient}");
            let message = err.to_string();
            assert!(
                message.starts_with("PGHOSTADDR is set while both"),
                "{message}"
            );
            for fragment in [MIGRATE_SECRET, SECRET, "migrator", "example", ambient] {
                assert!(!message.contains(fragment), "{message}");
            }
        }
        // An empty PGHOSTADDR is not set.
        assert!(migrate_config(&both, Some("")).is_ok());
        // With one URL, PGHOSTADDR keeps its documented effect: it decides
        // the remote judgement of that URL.
        for vars in [
            &[
                (MIGRATE_URL_VAR, "postgres://u@localhost/skyoauth"),
                (RUNTIME_ROLE_VAR, "skyoauth_runtime"),
            ][..],
            &[(DATABASE_URL_VAR, "postgres://u@localhost/skyoauth")][..],
        ] {
            let config = migrate_config(vars, Some("10.0.0.5")).unwrap();
            assert_eq!(config.database().hostaddr, Some(REMOTE), "{vars:?}");
            assert!(matches!(
                config.database().connect_options().get_ssl_mode(),
                PgSslMode::VerifyFull
            ));
        }
    }

    #[test]
    fn url_errors_name_the_variable_that_was_read() {
        type Variant = fn(&'static str) -> ConfigError;
        let cases: [(String, Variant); 5] = [
            (format!("mysql://u:{SECRET}@h/db"), ConfigError::InvalidUrl),
            (
                format!("postgres://u:40417?{SECRET}@h/db"),
                ConfigError::UnencodedUrlCharacter,
            ),
            (
                format!("postgres://u@h/db#{SECRET}"),
                ConfigError::UrlFragment,
            ),
            (
                format!("postgres://u@h/db?sslpassword={SECRET}"),
                ConfigError::UnsupportedQueryParameter,
            ),
            (
                format!("postgres://u@h/db?user=bob%3F{SECRET}"),
                ConfigError::QuestionMarkInName,
            ),
        ];
        for (url, expected) in cases {
            // With the migrate URL set, its errors name it.
            let err = migrate_config(
                &[
                    (MIGRATE_URL_VAR, &url),
                    (RUNTIME_ROLE_VAR, "skyoauth_runtime"),
                    (DATABASE_URL_VAR, "postgres://u@localhost/db"),
                ],
                None,
            )
            .unwrap_err();
            assert_eq!(err, expected(MIGRATE_URL_VAR), "{url}");
            let message = err.to_string();
            assert!(
                message.starts_with("SKYOAUTH_DATABASE_MIGRATE_URL "),
                "{message}"
            );
            assert!(!message.contains(DATABASE_URL_VAR), "{message}");
            assert!(!message.contains(SECRET), "{message}");
            // In the fallback, and for the runtime URL, they name that one.
            let fallback = migrate_config(&[(DATABASE_URL_VAR, &url)], None).unwrap_err();
            let runtime = config(&[(DATABASE_URL_VAR, &url)]).unwrap_err();
            for err in [fallback, runtime] {
                assert_eq!(err, expected(DATABASE_URL_VAR), "{url}");
                let message = err.to_string();
                assert!(message.starts_with("SKYOAUTH_DATABASE_URL "), "{message}");
                assert!(!message.contains(MIGRATE_URL_VAR), "{message}");
                assert!(!message.contains(SECRET), "{message}");
            }
        }
        let err = DatabaseConfig::from_lookup_with_ambient_hostaddr(
            MIGRATE_URL_VAR,
            Purpose::Migrate,
            |_| None,
            None,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "SKYOAUTH_DATABASE_MIGRATE_URL is not set");
    }

    #[test]
    fn each_url_gets_the_strict_tls_default_on_its_own() {
        let mode = |var, purpose, vars: &[(&str, &str)]| {
            let lookup = |name: &str| {
                vars.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| v.to_string())
            };
            DatabaseConfig::from_lookup_with_ambient_hostaddr(var, purpose, lookup, None)
                .unwrap()
                .connect_options()
                .get_ssl_mode()
        };
        // A weak explicit mode in one URL does not weaken the other's default.
        let vars = [
            (MIGRATE_URL_VAR, "postgres://u@migrate-db.example/db"),
            (
                DATABASE_URL_VAR,
                "postgres://u@runtime-db.example/db?sslmode=disable",
            ),
        ];
        let migrate = mode(MIGRATE_URL_VAR, Purpose::Migrate, &vars);
        assert!(matches!(migrate, PgSslMode::VerifyFull), "{migrate:?}");
        let runtime = mode(DATABASE_URL_VAR, Purpose::Runtime, &vars);
        assert!(matches!(runtime, PgSslMode::Disable), "{runtime:?}");
        let vars = [
            (MIGRATE_URL_VAR, "postgres://u@localhost/db"),
            (DATABASE_URL_VAR, "postgres://u@runtime-db.example/db"),
        ];
        let migrate = mode(MIGRATE_URL_VAR, Purpose::Migrate, &vars);
        assert!(matches!(migrate, PgSslMode::Prefer), "{migrate:?}");
        let runtime = mode(DATABASE_URL_VAR, Purpose::Runtime, &vars);
        assert!(matches!(runtime, PgSslMode::VerifyFull), "{runtime:?}");
        // And through `MigrateConfig`.
        let config = migrate_config(
            &[
                (MIGRATE_URL_VAR, "postgres://u@migrate-db.example/db"),
                (RUNTIME_ROLE_VAR, "skyoauth_runtime"),
                (
                    DATABASE_URL_VAR,
                    "postgres://u@runtime-db.example/db?sslmode=disable",
                ),
            ],
            None,
        )
        .unwrap();
        let migrate = config.database().connect_options().get_ssl_mode();
        assert!(matches!(migrate, PgSslMode::VerifyFull), "{migrate:?}");
    }

    #[test]
    fn debug_shows_the_purpose_and_omits_the_password_and_the_url() {
        let (migrate, runtime) = (migrate_url(), runtime_url());
        let (migrate, runtime) = (migrate.as_str(), runtime.as_str());
        let two_urls = migrate_config(
            &[
                (MIGRATE_URL_VAR, migrate),
                (DATABASE_URL_VAR, runtime),
                (RUNTIME_ROLE_VAR, "skyoauth_runtime"),
            ],
            None,
        )
        .unwrap();
        let fallback = migrate_config(&[(DATABASE_URL_VAR, runtime)], None).unwrap();
        let runtime_config = config(&[(DATABASE_URL_VAR, runtime)]).unwrap();
        let new = new_config("localhost", None, None);
        for (debug, purpose, host) in [
            (
                format!("{:?}", two_urls.database()),
                "purpose: migrate,",
                "migrate-db.example",
            ),
            (
                format!("{two_urls:?}"),
                "purpose: migrate,",
                "migrate-db.example",
            ),
            (
                format!("{:?}", fallback.database()),
                "purpose: migrate,",
                "runtime-db.example",
            ),
            (
                format!("{runtime_config:?}"),
                "purpose: runtime,",
                "runtime-db.example",
            ),
            (format!("{new:?}"), "purpose: runtime,", "localhost"),
        ] {
            assert!(debug.contains(purpose), "{debug}");
            assert!(debug.contains(host), "{debug}");
            for fragment in [MIGRATE_SECRET, SECRET, "postgres://", "postgresql://"] {
                assert!(!debug.contains(fragment), "{fragment} in {debug}");
            }
        }
        // `migrate` also reads only the migrate URL's host.
        assert!(!format!("{two_urls:?}").contains("runtime-db.example"));
        assert_eq!(Purpose::Migrate.as_str(), "migrate");
        assert_eq!(Purpose::Runtime.as_str(), "runtime");
    }
}
